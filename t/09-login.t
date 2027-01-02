# The login service (Hearth::Login::App under Test::Mojo with a fake store) and
# its CLI module (prepare: group/user/permissions; reconcile: restart an old
# daemon; http_sites).
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use FindBin ();
use lib "$FindBin::Bin/../lib";
use Hearth;
use Hearth::Util qw(spew_atomic own_domain);
use Hearth::Identity::Password;
use JSON::PP ();

plan skip_all => 'Mojolicious is not installed (apt install libmojolicious-perl)' unless eval { require Test::Mojo; 1 };
$ENV{MOJO_REVERSE_PROXY} = 1;   # as hearth-login.service runs it: the client address comes from nginx's X-Forwarded-For
require Hearth::Login::App;
require Hearth::Login;
require Hearth::Identity::TOTP;

{
    package FakeStore;
    sub new { my $h = Hearth::Identity::Password::hash('open sesame');
              bless { accounts => { 1 => { account_id => 1, email => 'ann@home.test', display_name => 'Ann', status => 'active', roles => 'admin,user', hash => $h, created_at => '2026-12-01 09:00:00+00' },
                                    2 => { account_id => 2, email => 'off@home.test', display_name => 'Off', status => 'disabled', roles => '', hash => $h, created_at => '2026-12-02 09:00:00+00', disabled_at => '2026-12-20 18:30:00+00' } },
                      sessions => {}, audit => [] }, shift }
    sub find ($self, $email) { my ($a) = grep { lc $_->{email} eq lc $email } values %{ $self->{accounts} }; return $a }
    sub password_hash ($self, $id) { return $self->{accounts}{$id}{hash} }
    sub create_session ($self, %s) { $self->{sessions}{ $s{session_id} } = { %s, expires_at => '2027-01-01 00:00:00+00', created_at => 'now', last_seen_at => 'now' }; push @{ $self->{audit} }, "login.ok:$s{account_id}"; $self->_event($s{account_id}, 'login.ok', { client => $s{client} }); 1 }
    sub session ($self, $id) { my $s = $self->{sessions}{$id} or return undef; my $a = $self->{accounts}{ $s->{account_id} }; return undef unless $a->{status} eq 'active';
                               return { %$s, email => $a->{email}, display_name => $a->{display_name}, status => $a->{status}, roles => $a->{roles}, recovery_email => $a->{recovery_email}, second_factor_required => $a->{second_factor_required}, second_factor_required_epoch => $a->{second_factor_required_epoch} } }
    sub touch_session ($self, $id) { $self->{touched}{$id}++; 1 }
    # the API's tokens (docs/api.md), as api_token_resolve answers them: the raw token -> the account with kind, scope, name, session_id
    sub api_token_resolve ($self, $raw) { my $t = $self->{api_tokens}{$raw // ''} or return undef; my $a = $self->{accounts}{ $t->{account_id} }; return undef unless $a && $a->{status} eq 'active';
                                          return { %$t, email => $a->{email}, display_name => $a->{display_name}, status => $a->{status}, roles => [ grep { length } split /,/, $a->{roles} ], expires_at => '2027-06-01 00:00:00+00' } }
    sub delete_session ($self, $id) { return 0 unless delete $self->{sessions}{$id}; delete $self->{oauth_tokens}{$_} for grep { $self->{oauth_tokens}{$_}{session_id} eq $id } keys %{ $self->{oauth_tokens} // {} }; push @{ $self->{audit} }, 'logout'; 1 }
    # OAuth2 (schema 007): clients by id, codes taken once, tokens bound to the session
    sub oauth_client ($self, $id) { return $self->{oauth_clients}{$id} }
    sub oauth_client_ok ($self, $id, $secret) { my $c = $self->{oauth_clients}{$id} or return undef; return (defined $secret && Digest::SHA::sha256_hex($secret) eq $c->{secret_hash}) ? $c : undef }
    sub create_oauth_code ($self, %c) { $self->{oauth_codes}{ $c{code} } = { %c }; 1 }
    sub take_oauth_code ($self, $raw) { return undef unless defined $raw; return delete $self->{oauth_codes}{$raw} }
    sub create_oauth_token ($self, %t) { $self->{oauth_tokens}{ $t{token} } = { %t }; 1 }
    sub oauth_token ($self, $raw, $kind) { my $t = $self->{oauth_tokens}{ $raw // '' } or return undef; return undef unless $t->{kind} eq $kind && $self->{sessions}{ $t->{session_id} }; my $a = $self->{accounts}{ $t->{account_id} }; return undef unless $a && $a->{status} eq 'active'; return { %$t, email => $a->{email}, display_name => $a->{display_name}, expires => time + 3600 } }
    sub delete_oauth_token ($self, $raw) { return delete $self->{oauth_tokens}{ $raw // '' } ? 1 : 0 }
    sub login_failed ($self, $email, $client) { push @{ $self->{audit} }, "login.failed:$email"; push @{ $self->{failures} }, [ lc $email, $client ]; $self->_event(undef, 'login.failed', { email => lc $email, client => $client }); 1 }
    sub recent_failures ($self, $email, $client, $minutes = 15) { return scalar grep { $_->[0] eq lc $email || $_->[1] eq ($client // '') } @{ $self->{failures} // [] } }
    sub recent_failures_from ($self, $client, $minutes = 15) { return scalar grep { $_->[1] eq ($client // '') } @{ $self->{failures} // [] } }
    sub login_throttled ($self, $email, $client) { push @{ $self->{audit} }, "login.throttled:$email"; 1 }
    sub count_sessions ($self) { return scalar keys %{ $self->{sessions} } }
    sub set_password ($self, $id, $hash) { $self->{accounts}{$id}{hash} = $hash; push @{ $self->{audit} }, "password.set:$id"; $self->_event($id, 'password.set', {}); 1 }
    # the lists as Hearth::Identity::Store spells them since identity 009: active and disabled by default, one status, or all;
    # the admin page's search (prefix matches first, ten at most), the counts by status, purge by id, and the audit rows the
    # Activity page reads (structured, beside the strings the tests check: events => [ { audit_id, at, event, account_id, details, email } ])
    sub list ($self, %o) { return [ map { { %$_ } } sort { $a->{email} cmp $b->{email} } grep { defined $o{status} ? $_->{status} eq $o{status} : $o{all} ? 1 : $_->{status} =~ /^(active|disabled)$/ } values %{ $self->{accounts} } ] }
    sub search ($self, $q, %o) { my $t = lc $q; return [] unless length $t; my $lim = $o{limit} // 10;
                                 my @hit = sort { (CORE::index(lc $b->{email}, $t) == 0) <=> (CORE::index(lc $a->{email}, $t) == 0) || $a->{email} cmp $b->{email} }
                                            grep { ($o{all} || $_->{status} ne 'deleted') && (CORE::index(lc $_->{email}, $t) >= 0 || CORE::index(lc($_->{display_name} // ''), $t) >= 0) } values %{ $self->{accounts} };
                                 splice @hit, $lim if @hit > $lim; return [ map { { %$_ } } @hit ] }
    sub counts ($self) { my %n = (active => 0, disabled => 0, archived => 0, deleted => 0); $n{ $_->{status} }++ for values %{ $self->{accounts} }; return \%n }
    sub purge ($self, $id) { push @{ $self->{audit} }, "account.purged:$id"; $self->_event($id, 'account.purged', {}); return delete $self->{accounts}{$id} ? 1 : 0 }
    sub _event ($self, $id, $event, $d = {}) { my $k = ++$self->{nev}; push @{ $self->{events} }, { audit_id => $k, at => sprintf('2026-12-23 %02d:%02d:00+00', int($k / 60) % 24, $k % 60), event => $event, account_id => $id, details => JSON::PP->new->canonical->encode($d), email => (defined $id && $self->{accounts}{$id} ? $self->{accounts}{$id}{email} : undef) } }
    sub audit_rows ($self, %o) { my @r = reverse @{ $self->{events} // [] };
                                 @r = grep { (defined $_->{email} && lc $_->{email} eq lc $o{email}) || (JSON::PP->new->decode($_->{details})->{email} // '') eq lc $o{email} } @r if defined $o{email};
                                 @r = grep { $_->{event} eq $o{event} } @r if defined $o{event};
                                 splice @r, $o{limit} if defined $o{limit} && @r > $o{limit}; return map { { %$_ } } @r }
    sub known_roles ($self) { return ({ role => 'admin', description => 'may administer' }, { role => 'user', description => 'ordinary' }) }
    sub create ($self, %a) { die "duplicate key value violates unique constraint\n" if $self->find($a{email}); my $id = 1 + (sort { $b <=> $a } keys %{ $self->{accounts} })[0];
                             $self->{accounts}{$id} = { account_id => $id, email => $a{email}, display_name => $a{display_name}, status => 'active', roles => join(',', sort @{ $a{roles} // [] }), hash => $a{secret_hash}, created_at => '2026-12-07 00:00:00+00' }; push @{ $self->{audit} }, "account.created:$a{email}"; return $id }
    sub set_status ($self, $id, $status) { my $a = $self->{accounts}{$id}; $a->{status} = $status; my %stamp = (disabled => 'disabled_at', archived => 'archived_at', deleted => 'deleted_at');
                                           if ($status eq 'active') { delete @$a{qw(disabled_at archived_at deleted_at)} }
                                           else { $a->{ $stamp{$status} } = '2026-12-23 09:15:00+00'; delete $a->{hash} if $status eq 'deleted'; delete $self->{sessions}{$_} for grep { $self->{sessions}{$_}{account_id} == $id } keys %{ $self->{sessions} } }
                                           push @{ $self->{audit} }, "account.$status:$id"; $self->_event($id, "account.$status", {}); 1 }
    # grant: the admin role marks the account as needing a second factor (identity 014) unless admin_second_factor => 0, as the store does
    sub grant ($self, $id, $role, %o) { my %r = map { $_ => 1 } split /,/, $self->{accounts}{$id}{roles}; $r{$role} = 1; $self->{accounts}{$id}{roles} = join(',', sort keys %r); $self->_event($id, 'role.granted', { role => $role }); push @{ $self->{grants} }, [ $id, $role, { %o } ];
                                          if ($role eq 'admin' && ($o{admin_second_factor} // 1) && !$self->{accounts}{$id}{second_factor_required}) { @{ $self->{accounts}{$id} }{qw(second_factor_required second_factor_required_epoch)} = (1, time); $self->_event($id, 'second_factor.required', { reason => 'the admin role' }) } 1 }
    sub revoke ($self, $id, $role, %o) { $self->{accounts}{$id}{roles} = join(',', sort grep { $_ ne $role } split /,/, $self->{accounts}{$id}{roles}); $self->_event($id, 'role.revoked', { role => $role }); 1 }
    sub grace_cols ($self) { 1 }
    sub clear_enrol_only ($self, $sid) { my $s = $self->{sessions}{$sid} or return 0; return delete $s->{enrol_only} ? 1 : 0 }
    sub sessions_of ($self, $id) { return map { { %$_ } } sort { $a->{session_id} cmp $b->{session_id} } grep { $_->{account_id} == $id } values %{ $self->{sessions} } }
    sub delete_other_sessions ($self, $id, $keep) { my @gone = grep { $self->{sessions}{$_}{account_id} == $id && $_ ne $keep } keys %{ $self->{sessions} }; delete $self->{sessions}{$_} for @gone; return scalar @gone }
    sub aliases_of ($self, $id) { return map { { %$_ } } sort { $a->{address} cmp $b->{address} } grep { $_->{account_id} == $id } values %{ $self->{aliases} // {} } }
    sub find_alias ($self, $address) { my $a = $self->{aliases}{ lc $address } or return undef; return { %$a, email => $self->{accounts}{ $a->{account_id} }{email} } }
    sub add_alias ($self, $id, $address, $forward_to = undef) { die "duplicate key value\n" if $self->{aliases}{ lc $address }; $self->{aliases}{ lc $address } = { alias_id => ++$self->{next_alias}, address => $address, account_id => $id, forward_to => $forward_to, created_at => 'now' }; push @{ $self->{audit} }, "alias.added:$address"; return $self->{next_alias} }
    sub remove_alias ($self, $address) { return 0 unless delete $self->{aliases}{ lc $address }; push @{ $self->{audit} }, "alias.removed:$address"; 1 }
    sub set_alias_enabled ($self, $address, $on) { my $a = $self->{aliases}{ lc $address } or return 0; $a->{enabled} = $on ? 1 : 0; push @{ $self->{audit} }, ($on ? 'alias.enabled' : 'alias.disabled') . ":$address"; 1 }
    # the ownership rule and the block, as Hearth::Identity::Store spells them (the SQL ones are exercised against the real schema in t/42)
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
        if ($k->{kind} eq 'alias') { $self->{aliases}{$addr}{enabled} = 0; $how = 'paused' } else { $self->{aliases}{$addr} = { alias_id => 99, address => $addr, account_id => $id, enabled => 0 }; $how = 'added' }
        @{ $self->{aliases}{$addr} }{qw(blocked_at blocked_via blocked_link)} = ('2026-12-10 09:30:00+00', $o{via} // 'block_link', undef);   # where the block came from (identity 008)
        $self->_event($id, 'alias.blocked', { address => $addr, via => $o{via} // 'block_link' }); push @{ $self->{audit} }, "alias.blocked:$addr:$how:" . ($o{via} // 'block_link'); return $how;
    }
    sub unblock_alias ($self, $id, $address, %o) { my $a = $self->{aliases}{ lc $address }; return 0 unless $a && $a->{account_id} == $id && !($a->{enabled} // 1); $a->{enabled} = 1; delete @$a{qw(blocked_at blocked_via blocked_link)}; push @{ $self->{audit} }, 'alias.unblocked:' . lc $address; 1 }
    sub create_token ($self, $id, $kind, $hours) { my $raw = "tok$kind" . ++$self->{ntok} . ('x' x 30); $_->{used} = 1 for grep { $_->{account_id} == $id && $_->{kind} eq $kind } values %{ $self->{tokens} // {} }; $self->{tokens}{$raw} = { account_id => $id, kind => $kind, hours => $hours }; push @{ $self->{audit} }, "token.$kind:$id"; return $raw }
    sub token ($self, $raw) { my $t = $self->{tokens}{ $raw // '' } or return undef; return undef if $t->{used}; my $a = $self->{accounts}{ $t->{account_id} }; return { %$t, token_hash => 'h', expires_at => 'later', email => $a->{email}, display_name => $a->{display_name}, status => $a->{status} } }
    sub spend_token ($self, $raw) { my $t = $self->{tokens}{ $raw // '' } or return 0; return 0 if $t->{used}; $t->{used} = 1; 1 }
    sub reset_requested ($self, $email, $client) { push @{ $self->{audit} }, "reset.requested:$email"; push @{ $self->{resets} }, $client // ''; 1 }
    sub recent_token_requests ($self, $client, $minutes = 15) { return scalar grep { $_ eq ($client // '') } @{ $self->{resets} // [] } }
    sub mail_failed ($self, $id, $what, $error) { push @{ $self->{audit} }, "mail.failed:$what"; 1 }
    sub roles_of ($self, $id) { return grep { length } split /,/, $self->{accounts}{$id}{roles} // '' }
    # the API's personal tokens (identity 010) as the account page lists and revokes them, and the recovery address
    sub personal_tokens_of ($self, $id) { return [ map { { %$_ } } sort { $b->{created_at} cmp $a->{created_at} } grep { $_->{account_id} == $id } values %{ $self->{ptokens} // {} } ] }
    sub revoke_personal_token ($self, $id, $tid) { my ($k) = grep { $self->{ptokens}{$_}{account_id} == $id && $self->{ptokens}{$_}{id} eq $tid } keys %{ $self->{ptokens} // {} }; return 0 unless defined $k;
                                                    delete $self->{ptokens}{$k}; push @{ $self->{audit} }, "token.revoked:$tid"; 1 }
    sub set_recovery_email ($self, $id, $email) { $email = defined $email ? lc($email =~ s/^\s+|\s+$//gr) : undef; $email = undef if defined $email && !length $email;
                                                  die "a recovery address looks like name\@domain\n" if defined $email && $email !~ /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
                                                  die "the recovery address must be another address than the account's own\n" if defined $email && $email eq lc $self->{accounts}{$id}{email};
                                                  $self->{accounts}{$id}{recovery_email} = $email; delete $self->{accounts}{$id}{recovery_confirmed_at}; delete $self->{mail}{$id};
                                                  $_->{used} = 1 for grep { $_->{account_id} == $id && $_->{kind} eq 'confirm' } values %{ $self->{tokens} // {} };
                                                  push @{ $self->{audit} }, (defined $email ? "recovery.set:$email" : 'recovery.cleared'); 1 }
    sub basic_ok ($self, $id, $client) { push @{ $self->{audit} }, "login.basic:$id"; 1 }
    # the second factor (identity 011) as the page uses it: the app's key kept plain here, the codes checked with the real
    # arithmetic (Hearth::Identity::TOTP), the recovery codes spent once, the session's proof a unix time
    sub second_factor_of ($self, $id) { my $f = $self->{factors}{$id} or return undef; return { kind => 'totp', enrolled_at => $f->{enrolled_at}, confirmed_at => $f->{confirmed_at}, last_used_at => $f->{last_used_at}, confirmed => defined $f->{confirmed_at} ? 1 : 0 } }
    sub pending_totp ($self, $id) { my $f = $self->{factors}{$id}; return ($f && !defined $f->{confirmed_at}) ? $f->{secret} : undef }
    sub enrol_totp ($self, $id) { my $cur = $self->{factors}{$id}; die "a second factor is enrolled already: turn it off first\n" if $cur && defined $cur->{confirmed_at};
                                  my @codes = map { Hearth::Identity::TOTP::recovery_code() } 1 .. 10;
                                  $self->{factors}{$id} = { secret => Hearth::Identity::TOTP::new_secret(), enrolled_at => '2026-12-24 09:00:00+00', confirmed_at => undef, last_used_at => undef, last_step => undef, codes => { map { Hearth::Identity::TOTP::normalize_recovery($_) => 0 } @codes } };
                                  push @{ $self->{audit} }, "2fa.enrol:$id"; return { secret => $self->{factors}{$id}{secret}, recovery_codes => \@codes } }
    sub confirm_totp ($self, $id, $code, %o) { my $f = $self->{factors}{$id}; return 0 unless $f && !defined $f->{confirmed_at}; my $step = Hearth::Identity::TOTP::verify($f->{secret}, $code, time) // return 0;
                                               @$f{qw(confirmed_at last_used_at last_step)} = ('2026-12-24 09:01:00+00', '2026-12-24 09:01:00+00', $step); $self->_event($id, 'second_factor.enrolled', { kind => 'totp', via => $o{via} }); push @{ $self->{audit} }, "second_factor.enrolled:$id"; 1 }
    sub second_factor_ok ($self, $id, $code, %o) { my $f = $self->{factors}{$id}; return undef unless $f && defined $f->{confirmed_at};
                                                   if (Hearth::Identity::TOTP::normalize($code) =~ /^\d{6}$/) { my $step = Hearth::Identity::TOTP::verify($f->{secret}, $code, time, $f->{last_step}) // return undef; $f->{last_step} = $step; $f->{last_used_at} = '2026-12-24 10:00:00+00'; return 'totp' }
                                                   my $k = Hearth::Identity::TOTP::normalize_recovery($code); return undef unless exists $f->{codes}{$k} && !$f->{codes}{$k}; $f->{codes}{$k} = 1; $self->_event($id, 'recovery_code.used', { left => $self->recovery_codes_left($id) }); return 'recovery' }
    sub recovery_codes_left ($self, $id) { my $f = $self->{factors}{$id} or return 0; return scalar grep { !$_ } values %{ $f->{codes} } }
    sub remove_second_factor ($self, $id, %o) { delete $self->{factors}{$id} or return 0; delete $_->{second_factor_epoch} for grep { $_->{account_id} == $id } values %{ $self->{sessions} }; $self->_event($id, $o{reset} ? 'second_factor.reset' : 'second_factor.removed', { via => $o{via} }); push @{ $self->{audit} }, "second_factor.removed:$id"; 1 }
    sub admin_step_up ($self, $id, $sid, %o) { $self->{sessions}{$sid}{second_factor_epoch} = time; $self->_event($id, 'admin.step_up', { method => $o{method}, via => $o{via}, client => $o{client} }); push @{ $self->{audit} }, "admin.step_up:$id:$o{method}:" . ($o{token} // 1); return { token => undef, expires_in => 3600, expires_at => time + 3600 } }
    sub second_factor_tries ($self, $id, $minutes = 10) { return scalar @{ $self->{sf_fails}{$id} // [] } }
    sub second_factor_failed ($self, $id, %o) { push @{ $self->{sf_fails}{$id} }, $o{client}; $self->_event($id, 'second_factor.failed', { client => $o{client}, via => $o{via} }); push @{ $self->{audit} }, "second_factor.failed:$id"; 1 }
    sub step_ups ($self, $email, $limit = 5) { return $self->audit_rows(email => $email, event => 'admin.step_up', limit => $limit) }
    # identity 013 as the page uses it: the recovery address's confirmation, the mail factor, the challenge a sign-in or a step-up waits in
    # (codes and links kept plain here), trusted browsers, the operator's mark
    sub mf_cols ($self) { 1 }
    sub find_by_id ($self, $id) { my $a = $self->{accounts}{$id // ''} or return undef; return { %$a } }
    sub session_proved ($self, $sid) { $self->{sessions}{$sid}{second_factor_epoch} = time; 1 }
    sub recovery_address ($self, $id) { my $a = $self->{accounts}{$id}; return undef unless defined $a->{recovery_email} && length $a->{recovery_email};
                                        return { address => $a->{recovery_email}, confirmed_at => $a->{recovery_confirmed_at}, confirmed => defined $a->{recovery_confirmed_at} ? 1 : 0, settled => $a->{recovery_settled} ? 1 : 0 } }
    sub recovery_confirm_token ($self, $id) { $self->recovery_address($id) or die "no recovery address is set\n"; return $self->create_token($id, 'confirm', 24) }
    sub confirm_recovery_email ($self, $id, %o) { my $a = $self->{accounts}{$id}; return 0 unless defined $a->{recovery_email}; $a->{recovery_confirmed_at} = '2026-12-25 10:00:00+00'; $self->_event($id, 'recovery.confirmed', {}); push @{ $self->{audit} }, "recovery.confirmed:$id"; 1 }
    sub factors_of ($self, $id) { my @f; if (my $t = $self->{factors}{$id}) { push @f, { kind => 'totp', confirmed => defined $t->{confirmed_at} ? 1 : 0, enrolled_at => $t->{enrolled_at}, last_used_at => $t->{last_used_at} } }
                                  if (my $m = $self->{mail}{$id}) { push @f, { kind => 'mail', confirmed => 1, address => $m->{address}, enrolled_at => $m->{enrolled_at}, last_used_at => $m->{last_used_at} } } return @f }
    sub mail_factor_of ($self, $id) { my ($m) = grep { $_->{kind} eq 'mail' } $self->factors_of($id); return $m }
    sub has_factor ($self, $id) { return (grep { $_->{confirmed} } $self->factors_of($id)) ? 1 : 0 }
    sub factor_kinds ($self, $id) { return map { $_->{kind} } grep { $_->{confirmed} } $self->factors_of($id) }
    sub enrol_mail_factor ($self, $id, %o) { my $r = $self->recovery_address($id) or die "set a recovery address first (Recovery address on the account page)\n";
                                             die "confirm the recovery address first: a confirmation mail with a link goes to it\n" unless $r->{confirmed};
                                             die "the recovery address $r->{address} is inside this realm's own domains: a mailbox the password opens cannot be the second factor\n" if Hearth::Identity::Store::in_suite($r->{address}, $o{domains});
                                             $self->{mail}{$id} = { address => $r->{address}, enrolled_at => '2026-12-25 10:05:00+00' }; $self->_event($id, 'second_factor.enrolled', { kind => 'mail', address => $r->{address}, via => $o{via} }); push @{ $self->{audit} }, "second_factor.enrolled:mail:$id"; return { address => $r->{address} } }
    sub remove_mail_factor ($self, $id, %o) { delete $self->{mail}{$id} or return 0; $self->_event($id, 'second_factor.removed', { kind => 'mail', via => $o{via} }); push @{ $self->{audit} }, "second_factor.removed:mail:$id"; 1 }
    sub remove_totp ($self, $id, %o) { delete $self->{factors}{$id} or return 0; $self->_event($id, 'second_factor.removed', { kind => 'totp', via => $o{via} }); push @{ $self->{audit} }, "second_factor.removed:totp:$id"; 1 }
    sub new_recovery_codes ($self, $id, %o) { my $f = $self->{factors}{$id}; die "no authenticator app is enrolled: the recovery codes belong to one\n" unless $f && defined $f->{confirmed_at};
                                              my @codes = map { Hearth::Identity::TOTP::recovery_code() } 1 .. 10; $f->{codes} = { map { Hearth::Identity::TOTP::normalize_recovery($_) => 0 } @codes }; push @{ $self->{audit} }, "recovery_codes.renewed:$id"; return \@codes }
    sub create_challenge ($self, $id, %o) { my $kind = $o{kind} // 'login'; my $attempt = $kind eq 'login' ? ($o{attempt} // ('att' . ++$self->{natt} . ('a' x 40))) : undef;
                                            if (defined $o{session_id}) { delete $self->{challenges}{$_} for grep { ($self->{challenges}{$_}{session_id} // '') eq $o{session_id} && $self->{challenges}{$_}{status} ne 'used' } keys %{ $self->{challenges} // {} } }
                                            my $cid = ++$self->{nch};
                                            $self->{challenges}{$cid} = { challenge_id => $cid, account_id => $id, kind => $kind, attempt => $attempt, session_id => $o{session_id}, client => $o{client}, user_agent => $o{user_agent}, next_path => $o{next}, status => 'open', tries => 0, created_epoch => time, expires_epoch => time + 600, sent_to => undef };
                                            return { challenge_id => $cid, attempt => $attempt } }
    sub _ch ($self, $c) { return undef unless $c; return { %$c, expires_in => ($c->{status} eq 'expired' ? 0 : 600) } }
    sub challenge ($self, $cid) { return $self->_ch($self->{challenges}{$cid // ''}) }
    sub challenge_by_attempt ($self, $raw) { my ($c) = grep { defined $_->{attempt} && $_->{attempt} eq ($raw // '') } values %{ $self->{challenges} // {} }; return $self->_ch($c) }
    sub challenge_of_session ($self, $sid) { my ($c) = sort { $b->{challenge_id} <=> $a->{challenge_id} } grep { ($_->{session_id} // '') eq ($sid // '') && $_->{status} ne 'used' } values %{ $self->{challenges} // {} }; return $self->_ch($c) }
    sub challenge_by_link ($self, $raw) { my ($c) = grep { defined $_->{link} && $_->{link} eq ($raw // '') } values %{ $self->{challenges} // {} }; return $self->_ch($c) }
    sub mail_code_for ($self, $cid, %o) { my $c = $self->{challenges}{$cid} or die "no such sign-in attempt\n"; die "this attempt is $c->{status}: sign in again\n" if $c->{status} =~ /^(?:approved|refused|used|expired)$/;
                                          my $m = $self->mail_factor_of($c->{account_id}) or die "the mail factor is not enrolled for this account\n";
                                          my $n = grep { $_ > time - 3600 } @{ $self->{mailed}{ $c->{account_id} } // [] }; die "three codes an hour: wait before asking for another\n" if $n >= 3; push @{ $self->{mailed}{ $c->{account_id} } }, time;
                                          $c->{code} = sprintf('%010d', ++$self->{ncode} * 1234567); $c->{link} = 'lnk' . $self->{ncode} . ('l' x 40); @$c{qw(status sent_to sent_epoch tries)} = ('sent', $m->{address}, time, 0);
                                          $self->_event($c->{account_id}, 'second_factor.mailed', { kind => $c->{kind}, to => Hearth::Identity::Store::mask_address($m->{address}) }); push @{ $self->{audit} }, "second_factor.mailed:$c->{account_id}"; return { code => $c->{code}, link => $c->{link}, to => $m->{address} } }
    sub check_mail_code ($self, $cid, $code) { my $c = $self->{challenges}{$cid} or return 0; my $d = ($code // '') =~ s/\D//gr; if ($c->{status} eq 'sent' && $c->{tries} < 5 && defined $c->{code} && $d eq $c->{code}) { @$c{qw(status approved_via)} = ('approved', 'code'); return 1 } $c->{tries}++; return 0 }
    sub mark_challenge_approved ($self, $cid, $via) { my $c = $self->{challenges}{$cid} or return 0; return 0 if $c->{status} =~ /^(?:approved|refused|used)$/; @$c{qw(status approved_via)} = ('approved', $via); 1 }
    sub approve_challenge ($self, $raw, %o) { my ($c) = grep { defined $_->{link} && $_->{link} eq ($raw // '') } values %{ $self->{challenges} // {} }; return undef unless $c && $c->{status} eq 'sent'; @$c{qw(status approved_via link)} = ('approved', 'link', undef);
                                              $self->_event($c->{account_id}, 'second_factor.approved', { kind => $c->{kind}, via => 'link' }); push @{ $self->{audit} }, "second_factor.approved:$c->{account_id}"; return { challenge_id => $c->{challenge_id}, account_id => $c->{account_id}, kind => $c->{kind}, client => $c->{client} } }
    sub refuse_challenge ($self, $raw, %o) { my ($c) = grep { defined $_->{link} && $_->{link} eq ($raw // '') } values %{ $self->{challenges} // {} }; return undef unless $c && $c->{status} !~ /^(?:used|refused)$/; @$c{qw(status link)} = ('refused', undef);
                                             $self->_event($c->{account_id}, 'second_factor.refused', { kind => $c->{kind} }); push @{ $self->{audit} }, "second_factor.refused:$c->{account_id}"; return { challenge_id => $c->{challenge_id}, account_id => $c->{account_id}, kind => $c->{kind}, client => $c->{client} } }
    sub complete_challenge ($self, $cid) { my $c = $self->{challenges}{$cid} or return 0; return 0 unless $c->{status} eq 'approved'; $c->{status} = 'used'; 1 }
    sub cancel_challenge ($self, $cid) { return delete $self->{challenges}{$cid} ? 1 : 0 }
    sub trust_browser ($self, $id, %o) { my $raw = 'brw' . ++$self->{nbrw} . ('b' x 40); my $name = Hearth::Identity::Store::browser_name($o{user_agent});
                                         $self->{browsers}{$raw} = { id => substr(Digest::SHA::sha256_hex($raw), 0, 12), account_id => $id, name => $name, client => $o{client}, user_agent => $o{user_agent}, created_at => '2026-12-25 10:10:00+00', last_seen_at => '2026-12-25 10:10:00+00', expires_at => '2027-01-24 10:10:00+00' };
                                         $self->_event($id, 'browser.trusted', { name => $name, client => $o{client} }); push @{ $self->{audit} }, "browser.trusted:$id"; return $raw }
    sub trusted_browser ($self, $raw, $id) { my $b = $self->{browsers}{$raw // ''} or return undef; return undef unless $b->{account_id} == $id; return { %$b } }
    sub trusted_browsers_of ($self, $id) { return map { { %$_ } } sort { $a->{id} cmp $b->{id} } grep { $_->{account_id} == $id } values %{ $self->{browsers} // {} } }
    sub forget_browser ($self, $id, $handle, %o) { my ($k) = grep { $self->{browsers}{$_}{account_id} == $id && $self->{browsers}{$_}{id} eq ($handle // '') } keys %{ $self->{browsers} // {} }; return 0 unless defined $k; delete $self->{browsers}{$k}; push @{ $self->{audit} }, "browser.forgotten:$id"; 1 }
    sub forget_browsers ($self, $id, %o) { my @k = grep { $self->{browsers}{$_}{account_id} == $id } keys %{ $self->{browsers} // {} }; delete $self->{browsers}{$_} for @k; push @{ $self->{audit} }, "browsers.forgotten:$id" if @k; return scalar @k }
    sub set_second_factor_required ($self, $id, $on, %o) { $self->{accounts}{$id}{second_factor_required} = $on ? 1 : 0; 1 }
}
{
    package FakeRequests;
    # Hearth::Fleet::Requests as the admin page uses it (the shapes of docs/fleet.md "Admin requests": every time a unix epoch,
    # args a hashref, rows newest first); set_facts is the worker's side, used here to feed the Features pages
    sub new ($class, %o) { return bless { rows => [], facts => [], next => 0, %o }, $class }
    sub table_ok ($self) { 1 }
    sub add ($self, %o) { die "a request kind looks like feature.verb\n" unless ($o{kind} // '') =~ /^\w+\.[\w-]+$/; die "args must be a hash\n" unless ref $o{args} eq 'HASH'; die "asked_by is required\n" unless length($o{asked_by} // '');
                          my $id = ++$self->{next}; push @{ $self->{rows} }, { request_id => $id, kind => $o{kind}, args => { %{ $o{args} } }, target => $o{target}, asked_by => $o{asked_by}, asked_at => time - 100 + $id, state => 'queued', node => undef, started_at => undef, ended_at => undef, result => undef }; return $id }
    sub list ($self, %o) { my @r = reverse @{ $self->{rows} }; @r = grep { $_->{state} eq $o{state} } @r if defined $o{state}; @r = grep { $_->{kind} eq $o{kind} } @r if defined $o{kind}; splice @r, $o{limit} if defined $o{limit} && @r > $o{limit}; return map { { %$_, args => { %{ $_->{args} } } } } @r }
    sub get ($self, $id) { my ($r) = grep { $_->{request_id} == $id } @{ $self->{rows} }; return $r ? { %$r } : undef }
    sub cancel ($self, $id) { my ($r) = grep { $_->{request_id} == $id && $_->{state} eq 'queued' } @{ $self->{rows} } or return 0; $r->{state} = 'cancelled'; $r->{ended_at} = time; 1 }
    sub in_flight ($self) { return scalar grep { $_->{state} =~ /^(queued|running)$/ } @{ $self->{rows} } }
    sub facts ($self, %o) { return map { { %$_ } } sort { $a->{node} cmp $b->{node} || $a->{feature} cmp $b->{feature} } grep { !defined $o{feature} || $_->{feature} eq $o{feature} } @{ $self->{facts} } }
    sub set_facts ($self, %o) { @{ $self->{facts} } = grep { !($_->{feature} eq $o{feature} && $_->{node} eq $o{node}) } @{ $self->{facts} }; push @{ $self->{facts} }, { feature => $o{feature}, node => $o{node}, facts => $o{facts}, at => $o{at} // time - 30 }; 1 }
}

my $store = FakeStore->new;
my $t = Test::Mojo->new('Hearth::Login::App');
# the second factor's gate on the admin page is off here, so the admin pages below run on the password alone; the block at the
# end switches it on and walks it
$t->app->hearth({ base_domain => 'home.test', features => { login => { session_days => 7, admin_second_factor => JSON::PP::false } } });
$t->app->store($store);
$t->ua->max_redirects(0);
# one journal line per refused sign-in, the client address its last word (docs/login.md, "Brute force"): the badips
# feature's rules read them
my @warned; my $watch = sub ($app) { $app->log->level('warn')->unsubscribe('message')->on(message => sub ($log, $level, @lines) { push @warned, join(' ', @lines) if $level eq 'warn' }) }; $watch->($t->app);   # Mojolicious quiets the log under a test harness

$t->get_ok('/healthz')->status_is(200)->json_is('/ok' => Mojo::JSON->true)->json_is('/hearthd' => $Hearth::VERSION)->json_is('/db' => 'ok');
$t->get_ok('/')->status_is(302)->header_is(Location => '/login');
$t->get_ok('/login')->status_is(200)->text_like('h1' => qr/Sign in to home\.test/)->element_exists('input[name=email]')->element_exists('input[name=password]');
$t->get_ok('/whoami')->status_is(401)->json_is('/error' => 'not signed in');

$t->post_ok('/login' => form => { email => 'ann@home.test', password => 'wrong' })->status_is(401)->text_like('.error' => qr/do not match/);
is $store->{audit}[-1], 'login.failed:ann@home.test', 'failed login audited';
is $warned[-1], 'sign-in failed for ann@home.test from 127.0.0.1', 'one journal line, the client address last';
$t->post_ok('/login' => form => { email => 'off@home.test', password => 'open sesame' })->status_is(401);
is $store->{audit}[-1], 'login.failed:off@home.test', 'disabled account cannot sign in';
$t->post_ok('/login' => form => { email => 'nobody@home.test', password => 'open sesame' })->status_is(401);
$t->post_ok('/login' => form => { email => 'garbage', password => 'x' })->status_is(401);
$t->post_ok('/login' => form => { email => "x from 198.51.100.1\tor so", password => 'x' })->status_is(401);
is $warned[-1], 'sign-in failed for x?from?198.51.100.1?or?so from 127.0.0.1', 'what was typed is one word in the line: the client address stays the last word';
{   # the rendered badips rule reads these lines as the journal holds them (Mojolicious' prefix, then the words)
    require Hearth::BadIPs;
    my $line = $t->app->log->format->(time, 'warn', $warned[-1]); chomp $line;
    like $line, qr/^\[[^\]]+\] \[\d+\] \[warn\] sign-in failed for /, 'the line as the journal gets it';
    ok $line =~ /${\ Hearth::BadIPs::daemon_match('failed') }/ && $+{ip} eq '127.0.0.1', 'the badips rule for failed sign-ins takes the client address from it';
}
push @{ $store->{failures} }, [ 'ann@home.test', '127.0.0.1' ] for 1 .. 10;
$t->post_ok('/login' => form => { email => 'ann@home.test', password => 'open sesame' })->status_is(429)->header_is('Retry-After' => 900);
is $store->{audit}[-1], 'login.throttled:ann@home.test', "the form's throttle is audited";
is $warned[-1], 'sign-in throttled for ann@home.test from 127.0.0.1', 'and written to the journal';
ok $warned[-1] =~ /${\ Hearth::BadIPs::daemon_match('throttled') }/ && $+{ip} eq '127.0.0.1', 'the badips rule for throttled sign-ins reads it';
$store->{failures} = [];
# the account under attack from elsewhere: its owner is throttled too (the count is for the address OR the client), but
# their own address has not failed -- the line says refused, not throttled, and no badips rule counts it
push @{ $store->{failures} }, [ 'ann@home.test', '198.51.100.7' ] for 1 .. 10;
$t->post_ok('/login' => form => { email => 'ann@home.test', password => 'open sesame' })->status_is(429)->header_is('Retry-After' => 900);
is $warned[-1], 'sign-in refused for ann@home.test from 127.0.0.1: the account is throttled', "the owner's attempt is refused, not throttled: their address is not the guesser";
ok $warned[-1] !~ /${\ Hearth::BadIPs::daemon_match('throttled') }/ && $warned[-1] !~ /${\ Hearth::BadIPs::daemon_match('failed') }/, 'and no badips rule reads it';
$store->{failures} = [];

$t->post_ok('/login' => form => { email => 'ann@home.test', password => 'open sesame', next => '/apps/wiki' })->status_is(302)->header_is(Location => '/apps/wiki');
my $cookie = $t->tx->res->cookie('hearth_session');
ok $cookie, 'session cookie set';
like $cookie->value, qr/^[A-Za-z0-9]{48}$/, 'random session id';
ok $cookie->httponly, 'HttpOnly'; is $cookie->samesite, 'Lax', 'SameSite=Lax'; ok !$cookie->secure, 'not Secure over plain http (yet)';
ok !$cookie->domain, 'no Domain attribute when the request host is not under base_domain';
is $store->{sessions}{ $cookie->value }{days}, 7, 'session_days from config';
is $store->{sessions}{ $cookie->value }{account_id}, 1, 'session for ann';
my $sid = $cookie->value;

$t->get_ok('/whoami')->status_is(200)->json_is('/email' => 'ann@home.test')->json_is('/roles' => [qw(admin user)])->json_is('/account_id' => 1);
$t->header_is('X-Hearth-Email' => 'ann@home.test')->header_is('X-Hearth-Account' => 1)->header_is('X-Hearth-Roles' => 'admin,user');   # for nginx auth_request
# a site for one role (the metrics site, admins only): the role on the account passes, any other is a 403, not a 401
$t->get_ok('/whoami?role=admin')->status_is(200)->json_is('/email' => 'ann@home.test');
$t->get_ok('/whoami?role=editor')->status_is(403)->json_is('/error' => 'needs the editor role');
ok $store->{touched}{$sid}, 'session touched';
$t->get_ok('/')->status_is(302)->header_is(Location => '/account');
$t->get_ok('/account')->status_is(200)->text_like('h1' => qr/Your account/)->content_like(qr/ann\@home\.test/)->content_like(qr/None seen yet: the addresses at \@ann\.home\.test that mail comes to will be listed here/)->content_like(qr/Sessions <small>\(1\)/);
$t->get_ok('/account')->element_exists_not('a.launcher__tile[href="//notes.home.test/"]', 'no notes tile in the launcher: notes is not enabled')->element_exists_not('.apps', 'no row of app buttons on the page: the launcher in the header is the one list');
{
    local $t->app->hearth->{features}{notes} = { enabled => JSON::PP::true };
    $t->get_ok('/account')->status_is(200)->text_is('a.launcher__tile[href="//notes.home.test/"] .launcher__label' => 'Notes', 'the header\'s launcher lists notes once it is enabled');
}
# ann has the admin role: the Admin tile (an anchor, no handler) and the Admin entries of the account menu; the Metrics
# tile only once the metrics feature runs somewhere (fleet.metrics); the Account entry goes to the account site
$t->get_ok('/account')->status_is(200)->text_is('a.launcher__tile[href="//login.home.test/admin"] .launcher__label' => 'Admin', 'an admin gets the Admin tile')
  ->element_exists_not('a.launcher__tile[href="//metrics.home.test/"]', 'no Metrics tile: no metrics anywhere')
  ->text_is('.menu-group' => 'Admin')->text_is('#hearth-account-menu a.menu-item[href="//login.home.test/admin"]' => 'Admin page', 'and the menu entry under its heading')
  ->element_exists('#hearth-account-menu a.menu-item[href="http://account.home.test/"]', 'Manage your account points at the account site')
  ->content_unlike(qr/onclick=/, 'nothing carries a click handler');
{
    local $t->app->hearth->{fleet} = { metrics => '203.0.113.9' };
    $t->get_ok('/account')->status_is(200)->text_is('a.launcher__tile[href="//metrics.home.test/"] .launcher__label' => 'Metrics', 'fleet.metrics set: the Metrics tile')->element_exists('#hearth-account-menu a.menu-item[href="//metrics.home.test/"]');
}
# a plain user sees nothing of it
{
    $store->create(email => 'plain@home.test', display_name => 'Plain', roles => ['user'], secret_hash => Hearth::Identity::Password::hash('open sesame'));
    my $tp = Test::Mojo->new('Hearth::Login::App'); $tp->app->hearth($t->app->hearth); $tp->app->store($store); $tp->ua->max_redirects(0);
    $tp->post_ok('/login' => form => { email => 'plain@home.test', password => 'open sesame' })->status_is(302);
    $tp->get_ok('/account')->status_is(200)->element_exists('.launcher-btn', 'the launcher')->element_exists('#hearth-account-menu a.menu-item[href="http://account.home.test/"]', 'the account entry')
      ->element_exists_not('a.launcher__tile[href="//login.home.test/admin"]', 'no Admin tile')->element_exists_not('.launcher__group')->element_exists_not('.menu-group', 'no Admin entries in the menu')
      ->element_exists_not('a[href="/admin"]', 'no admin link at all');
    $tp->get_ok('/admin')->status_is(403, 'and the admin page says no');
}
# bearer token, no cookie
my $t2 = Test::Mojo->new('Hearth::Login::App'); $t2->app->hearth($t->app->hearth); $t2->app->store($store); $t2->ua->max_redirects(0);
$t2->get_ok('/whoami' => { Authorization => "Bearer $sid" })->status_is(200)->json_is('/email' => 'ann@home.test');
$t2->get_ok('/whoami' => { Authorization => 'Bearer nope' })->status_is(401);
# an API token is good here too (docs/api.md "One token everywhere"): a personal read token with no session, a sign-in token, an admin token
$store->{api_tokens}{ 'r' x 48 } = { account_id => 1, kind => 'personal', scope => 'read', name => 'phone', session_id => undef };
$store->{api_tokens}{ 'w' x 48 } = { account_id => 1, kind => 'session', scope => 'write', name => undef, session_id => $sid };
$store->{api_tokens}{ 'o' x 48 } = { account_id => 2, kind => 'personal', scope => 'write', name => 'old', session_id => undef };
$t2->get_ok('/whoami' => { Authorization => 'Bearer ' . ('r' x 48) })->status_is(200)->json_is('/email' => 'ann@home.test')->json_is('/roles' => [qw(admin user)])->json_is('/account_id' => 1)->json_like('/expires_at' => qr/^2027-06-01/, 'a personal read token: whoami answers the account, the token\'s own expiry');
$t2->get_ok('/whoami?role=admin' => { Authorization => 'Bearer ' . ('r' x 48) })->status_is(200, 'the roles are the account\'s');
$t2->get_ok('/auth' => { Authorization => 'Bearer ' . ('r' x 48) })->status_is(200)->json_is('/via' => 'token')->header_is('X-Hearth-Account' => 1)->header_is('X-Remote-User' => 'ann@home.test', '/auth for nginx: the token opens a site with auth: basic too');
$t2->get_ok('/auth' => { Authorization => 'Bearer ' . ('w' x 48) })->status_is(200)->json_is('/via' => 'token', 'a sign-in token (it is not the session id itself)');
$t2->get_ok('/whoami' => { Authorization => 'Bearer ' . ('o' x 48) })->status_is(401, 'a token of a disabled account opens nothing');
$t2->get_ok('/whoami' => { Authorization => 'Bearer ' . ('z' x 48) })->status_is(401, 'an unknown token: a stranger');
$t2->get_ok('/account' => { Authorization => 'Bearer ' . ('r' x 48) })->status_is(200, 'the account page reads with a read token');
$t2->post_ok('/account/recovery' => { Authorization => 'Bearer ' . ('r' x 48), Origin => 'https://login.home.test' } => form => { recovery_email => 'x@home.test' })->status_is(403)->json_is('/error' => 'this token may only read', 'a read token may not POST: 403 JSON before anything else');
$t2->get_ok('/account' => { Authorization => 'Bearer ' . ('r' x 48) })->status_is(200, 'and still reads');
# /auth: for nginx's auth_request on a site with auth: basic -- cookie, bearer or HTTP Basic
{
    my $ta = Test::Mojo->new('Hearth::Login::App'); $ta->app->hearth($t->app->hearth); $ta->app->store($store); $ta->ua->max_redirects(0);
    $watch->($ta->app);
    $ta->get_ok('/auth')->status_is(401)->header_is('WWW-Authenticate' => 'Basic realm="home.test"')->json_is('/error' => 'not signed in');
    $ta->get_ok('/auth' => { Cookie => "hearth_session=$sid" })->status_is(200)->header_is('X-Remote-User' => 'ann@home.test')->header_is('X-Hearth-Account' => 1)->json_is('/via' => 'session');
    $ta->get_ok('/auth' => { Authorization => "Bearer $sid" })->status_is(200)->json_is('/via' => 'session');
    $ta->get_ok('/auth?role=admin' => { Authorization => "Bearer $sid" })->status_is(200)->json_is('/via' => 'session');
    $ta->get_ok('/auth?role=editor' => { Authorization => "Bearer $sid" })->status_is(403)->json_is('/error' => 'needs the editor role');
    my $basic = sub ($u, $p) { return { Authorization => 'Basic ' . Mojo::Util::b64_encode("$u:$p", '') } };
    my $n = @{ $store->{audit} };
    $ta->get_ok('/auth' => $basic->('ann@home.test', 'open sesame'))->status_is(200)->header_is('X-Remote-User' => 'ann@home.test')->header_is('X-Hearth-Roles' => 'admin,user')->json_is('/via' => 'basic')->json_is('/roles' => [qw(admin user)]);
    is $store->{audit}[-1], 'login.basic:1', 'a checked password is audited'; is @{ $store->{audit} }, $n + 1;
    $ta->get_ok('/auth' => $basic->('Ann@home.test', 'open sesame'))->status_is(200)->json_is('/via' => 'basic');
    is @{ $store->{audit} }, $n + 1, 'the second check within 10 minutes is remembered, not audited again';
    $ta->get_ok('/auth' => $basic->('ann@home.test', 'wrong'))->status_is(401)->header_is('WWW-Authenticate' => 'Basic realm="home.test"');
    is $store->{audit}[-1], 'login.failed:ann@home.test', 'a wrong password counts as a failed sign-in';
    is $warned[-1], 'sign-in failed for ann@home.test from 127.0.0.1', 'and is written to the journal';
    $ta->get_ok('/auth' => $basic->('off@home.test', 'open sesame'))->status_is(401, 'a disabled account cannot sign in');
    $ta->get_ok('/auth' => $basic->('nobody@home.test', 'open sesame'))->status_is(401);
    $ta->get_ok('/auth' => { Authorization => 'Basic not-base64!' })->status_is(401, 'garbage is a stranger');
    $ta->get_ok('/auth' => { Authorization => 'Basic ' . Mojo::Util::b64_encode('nocolon', '') })->status_is(401, 'no password is a stranger');
    # the throttle: enough failures and even the right password waits
    push @{ $store->{failures} }, [ 'ann@home.test', '127.0.0.1' ] for 1 .. 10;
    $ta->get_ok('/auth' => $basic->('ann@home.test', 'open sesame'))->status_is(429)->header_is('Retry-After' => 900);
    is $store->{audit}[-1], 'login.throttled:ann@home.test', 'throttled is audited';
    is $warned[-1], 'sign-in throttled for ann@home.test from 127.0.0.1', 'and written to the journal';
    $store->{failures} = [];
    push @{ $store->{failures} }, [ 'ann@home.test', '198.51.100.7' ] for 1 .. 10;
    $ta->get_ok('/auth' => $basic->('ann@home.test', 'open sesame'))->status_is(429, 'the account under attack from elsewhere: the owner waits too');
    is $warned[-1], 'sign-in refused for ann@home.test from 127.0.0.1: the account is throttled', 'but the line is refused, not throttled: their address is not banned';
    $store->{failures} = [];
    # a disabled account is refused at once, even with the password remembered
    $store->{accounts}{1}{status} = 'disabled';
    $ta->get_ok('/auth' => $basic->('ann@home.test', 'open sesame'))->status_is(401, 'disabled: refused although the password check was cached');
    $store->{accounts}{1}{status} = 'active';
}
# next: only home
for my $case ([ 'https://evil.test/x' => '/' ], [ '//evil.test' => '/' ], [ 'http://wiki.home.test/page' => 'http://wiki.home.test/page' ], [ '' => '/' ]) {
    my $t3 = Test::Mojo->new('Hearth::Login::App'); $t3->app->hearth($t->app->hearth); $t3->app->store($store); $t3->ua->max_redirects(0);
    $t3->post_ok('/login' => form => { email => 'ann@home.test', password => 'open sesame', next => $case->[0] })->status_is(302)->header_is(Location => $case->[1]);
}
# cookie domain when the request is for a host under base_domain
my $t4 = Test::Mojo->new('Hearth::Login::App'); $t4->app->hearth($t->app->hearth); $t4->app->store($store); $t4->ua->max_redirects(0);
$t4->post_ok('/login' => { Host => 'login.home.test', 'X-Forwarded-Proto' => 'https' } => form => { email => 'ann@home.test', password => 'open sesame' })->status_is(302);
my $c4 = $t4->tx->res->cookie('hearth_session');
is $c4->domain, 'home.test', 'cookie shared across base_domain'; ok $c4->secure, 'Secure behind TLS';

# ---- the account page: the account's own domain and its masked addresses, sessions, password (POSTs must come from a page of ours)
my %origin = (Origin => 'http://login.home.test');
# no alias is made here, ever: the page has no form for one (the own domain makes every address the account's already)
$t->get_ok('/account')->status_is(200)->element_exists_not('form[action="/account/aliases"]', 'no alias form')->content_unlike(qr/Make a random alias|New alias|Forward to/, 'none of the old alias forms')
  ->content_like(qr/Every address at <strong>\@ann\.home\.test<\/strong> is yours and lands in your mailbox/, 'the own domain, explained')->content_like(qr/shop\@ann\.home\.test/, 'with an example')
  ->element_exists('form[action="/account/block"] input[name=address][placeholder="shop@ann.home.test"]', 'a Block form');
ok !$t->app->can('max_aliases'), 'no alias cap any more: nothing to cap';
# block an address at the own domain: a paused exact row appears, the list shows it blocked, unblock resumes it
$t->post_ok('/account/block' => \%origin => form => { address => ' Shop@Ann.home.test ' })->status_is(302)->header_is(Location => '/account');
is_deeply $store->{aliases}{'shop@ann.home.test'}, { alias_id => 99, address => 'shop@ann.home.test', account_id => 1, enabled => 0, blocked_at => '2026-12-10 09:30:00+00', blocked_via => 'page', blocked_link => undef }, 'blocked: an exact row of hers, paused (lowercased, trimmed), saying it came from the page';
is $store->{audit}[-1], 'alias.blocked:shop@ann.home.test:added:page', 'audited as a block from the page';
$t->get_ok('/account')->status_is(200)->content_like(qr/shop\@ann\.home\.test is blocked: mail to it is refused from now on/)
  ->content_like(qr/<div class="item paused" data-a="shop\@ann\.home\.test"><div class="who"><span class="addr">shop\@ann\.home\.test<\/span><small>blocked 2026-12-10 09:30 on the account page<\/small>/, 'listed as blocked, in the Blocked addresses block, saying when and where from')
  ->element_exists('details#blocked form#blocked-rows[action="/account/unblock"] button[name=address][value="shop@ann.home.test"]', 'with an Unblock button')->element_exists_not('form[action="/account/block"] button[value="shop@ann.home.test"]', 'and no block button');
$t->post_ok('/account/block' => \%origin => form => { address => 'shop@ann.home.test' })->status_is(302, 'blocking a blocked address: a plain notice, not an error page');
$t->get_ok('/account')->text_like('.notice' => qr/^shop\@ann\.home\.test is blocked already: nothing to do\.$/);
$t->post_ok('/account/unblock' => \%origin => form => { address => 'shop@ann.home.test' })->status_is(302);
is $store->{aliases}{'shop@ann.home.test'}{enabled}, 1, 'unblocked: the row is resumed'; is $store->{audit}[-1], 'alias.unblocked:shop@ann.home.test', 'audited';
$t->get_ok('/account')->content_like(qr/shop\@ann\.home\.test is unblocked: mail to it reaches you again/)->content_like(qr/<div class="item on" data-a="shop\@ann\.home\.test"><div class="who"><span class="addr">shop\@ann\.home\.test<\/span><small>at your own domain<\/small>/, 'listed as delivering, at the own domain')
  ->element_exists('details#addresses form#addr-rows[action="/account/block"] button[name=address][value="shop@ann.home.test"]', 'with a Block button');
$t->post_ok('/account/unblock' => \%origin => form => { address => 'shop@ann.home.test' })->status_is(302, 'unblocking an address that is not blocked: a plain notice');
$t->get_ok('/account')->text_like('.notice' => qr/^shop\@ann\.home\.test is not blocked: nothing to do\.$/);
# what cannot be blocked: her own address, somebody else's address or alias, an address at another's domain, garbage
$t->post_ok('/account/block' => \%origin => form => { address => 'ann@home.test' })->status_is(400)->text_like('.error' => qr/ann\@home\.test is your own address; it cannot be blocked/);
$t->post_ok('/account/block' => \%origin => form => { address => 'off@home.test' })->status_is(400)->text_like('.error' => qr/off\@home\.test is not one of your addresses \(yours are anything\@ann\.home\.test\)/);
$t->post_ok('/account/block' => \%origin => form => { address => 'x@off.home.test' })->status_is(400)->text_like('.error' => qr/is not one of your addresses/);
$t->post_ok('/account/block' => \%origin => form => { address => 'x@evil.test' })->status_is(400)->text_like('.error' => qr/is not one of your addresses/);
$t->post_ok('/account/block' => \%origin => form => { address => 'bad name!' })->status_is(400)->text_like('.error' => qr/An address looks like shop\@ann\.home\.test/);
$store->{aliases}{'other@home.test'} = { alias_id => 98, address => 'other@home.test', account_id => 2, forward_to => undef, created_at => 'now' };
$t->post_ok('/account/block' => \%origin => form => { address => 'other@home.test' })->status_is(400)->text_like('.error' => qr/not one of your addresses/);
ok $store->{aliases}{'other@home.test'}{enabled} // 1, 'someone else\'s alias stays as it is';
$t->post_ok('/account/unblock' => \%origin => form => { address => 'other@home.test' })->status_is(302, 'unblocking somebody else\'s: the notice, nothing changes'); ok $store->{aliases}{'other@home.test'}{enabled} // 1, 'still theirs, still on';
# an administrator's rows for her are listed and blockable: an alias elsewhere, a forward, a catch-all (the catch-all itself is not blockable from here)
$store->{aliases}{'sales@home.test'} = { alias_id => 97, address => 'sales@home.test', account_id => 1, forward_to => undef, created_at => 'now' };
$store->{aliases}{'fwd@home.test'} = { alias_id => 96, address => 'fwd@home.test', account_id => 1, forward_to => 'me@elsewhere.example', created_at => 'now' };
$store->{aliases}{'@other.example'} = { alias_id => 95, address => '@other.example', account_id => 1, forward_to => undef, created_at => 'now' };
$t->get_ok('/account')->status_is(200)->content_like(qr/sales\@home\.test<\/span><small>an alias, set up by an administrator/)->content_like(qr/fwd\@home\.test<\/span><small>an alias forwarding to me\@elsewhere\.example, set up by an administrator/)
  ->content_like(qr/<details class="panel block" id="domains" open>.*\@other\.example<\/span><small>everything at this domain reaches you: a catch-all set up by an administrator/s, 'the catch-all is one of her domains')->element_exists_not('form[action="/account/block"] button[value="@other.example"]', 'the catch-all has no block button')
  ->element_exists_not('details#addresses .item[data-a="@other.example"]', 'and is not among the addresses')->text_like('details#domains summary h2 small' => qr/^\(2\)$/, 'her own domain and the catch-all');
$t->post_ok('/account/block' => \%origin => form => { address => 'sales@home.test' })->status_is(302);
is $store->{aliases}{'sales@home.test'}{enabled}, 0, 'an administrator\'s alias of hers: paused'; is $store->{audit}[-1], 'alias.blocked:sales@home.test:paused:page';
$t->post_ok('/account/block' => \%origin => form => { address => 'anything@other.example' })->status_is(302, 'an address her catch-all takes');
is_deeply $store->{aliases}{'anything@other.example'}, { alias_id => 99, address => 'anything@other.example', account_id => 1, enabled => 0, blocked_at => '2026-12-10 09:30:00+00', blocked_via => 'page', blocked_link => undef }, 'gets its own paused row';
delete $store->{aliases}{$_} for qw(sales@home.test fwd@home.test @other.example anything@other.example shop@ann.home.test other@home.test);
# the blocks: open with a few rows, closed with "Show all N" past eight; the counts in the titles; a filter box over each list,
# one form with a button per row (1,200 rows are 1,200 buttons, not 1,200 forms)
$t->get_ok('/account')->status_is(200)->element_exists('details#addresses[open]', 'few addresses: open')->element_exists('details#blocked[open]')->element_exists('details#domains[open]')->element_exists('details#block-one[open]')
  ->text_like('details#domains summary h2 small' => qr/^\(1\)$/)->text_is('details#blocked summary .more .when-open' => 'Hide', 'a Show/Hide toggle in the summary')->text_is('details#blocked summary .more .when-closed' => 'Show', 'nothing to show all of');
$store->{aliases}{"m$_\@home.test"} = { alias_id => 1000 + $_, address => "m$_\@home.test", account_id => 1, enabled => ($_ % 2), blocked_at => ($_ % 2 ? undef : '2026-12-0' . ($_ % 9 + 1) . ' 10:00:00+00'), blocked_via => ($_ % 2 ? undef : 'cli') } for 1 .. 2400;
$t->get_ok('/account')->status_is(200)->element_exists('details#addresses:not([open])', 'many addresses: closed')->text_is('details#addresses summary .when-closed' => 'Show all 1,200')->text_is('details#addresses summary h2 small' => '(1,200)')
  ->element_exists('details#blocked:not([open])', 'many blocked: closed')->text_is('details#blocked summary .when-closed' => 'Show all 1,200')->element_exists('details#domains[open]', 'the domains stay open')
  ->element_exists('input[type=search][data-filter="#blocked-rows"]', 'a filter box over the block list')->element_exists('input[type=search][data-filter="#addr-rows"]', 'and over the addresses')
  ->content_like(qr/blocked 2026-12-0\d 10:00 by an administrator/, 'a cli block says so')->element_exists('form#blocked-rows[action="/account/unblock"] .item[data-a="m2@home.test"] button[name=address][value="m2@home.test"]', 'one form, a button per row')
  ->content_unlike(qr/onclick=/, 'no script per row');
cmp_ok scalar(() = $t->tx->res->body =~ /<form /g), '<', 10, 'a handful of forms on the page with 2,400 rows (sign out, the addresses, the block list, block one, password), not one per row';
delete $store->{aliases}{"m$_\@home.test"} for 1 .. 2400;
# the mail domains: base_domain and the mail feature's; an account under none of them has no domain of its own
$t->app->hearth({ base_domain => 'home.test', features => { login => { session_days => 7 }, mail => { domains => ['Other.Example'] } } });
delete $t->app->{mail_domains};
is_deeply $t->app->mail_domains, ['home.test', 'other.example'], 'mail domains: base_domain plus the mail feature\'s';
$t->app->hearth({ base_domain => 'other.test', features => { login => { session_days => 7 } } }); delete $t->app->{$_} for qw(mail_domains base_domain);
$t->get_ok('/account')->status_is(200)->content_like(qr/Your address is not under one of this realm's mail domains, so no domain of your own is served here/)->content_like(qr/None seen yet\./);
$t->post_ok('/account/block' => { Origin => 'http://login.other.test' } => form => { address => 'shop@ann.home.test' })->status_is(400)->text_like('.error' => qr/shop\@ann\.home\.test is not one of your addresses\./, 'no own domain: nothing at it is hers');
$t->app->hearth({ base_domain => 'home.test', features => { login => { session_days => 7, admin_second_factor => JSON::PP::false } } }); delete $t->app->{$_} for qw(mail_domains base_domain);
# not from a page of ours: refused
$t->post_ok('/account/block' => form => { address => 'x@ann.home.test' })->status_is(403)->content_like(qr/did not come from a page of home\.test/);
$t->post_ok('/account/block' => { Origin => 'https://evil.test' } => form => { address => 'x@ann.home.test' })->status_is(403);
$t->post_ok('/account/block' => { Referer => 'https://wiki.home.test/page' } => form => { address => 'viaref@ann.home.test' })->status_is(302);
delete $store->{aliases}{'viaref@ann.home.test'};
# sessions: a second one, then sign out everywhere else
$store->create_session(session_id => 'z' x 48, account_id => 1, days => 7, client => '203.0.113.9');
my $nsess = scalar $store->sessions_of(1);   # the logins above left several
$t->get_ok('/account')->content_like(qr/Sessions <small>\(\Q$nsess\E\)/)->content_like(qr/another .{1,3} from 203\.0\.113\.9/)->element_exists('form[action="/account/sessions/clear"]');
$t->post_ok('/account/sessions/clear' => \%origin)->status_is(302);
ok !$store->{sessions}{'z' x 48}, 'the other session is gone'; ok $store->{sessions}{$sid}, 'this one stays';
is scalar $store->sessions_of(1), 1, 'only this session is left';
$t->get_ok('/account')->content_like(qr/Signed out of \d+ other sessions?/)->content_like(qr/Sessions <small>\(1\)/);
# password: wrong current, mismatch, too short, then a real change (which signs out the other sessions)
$t->post_ok('/account/password' => \%origin => form => { current => 'wrong', password => 'new sesame pw!', password2 => 'new sesame pw!' })->status_is(400)->text_like('.error' => qr/current password is not right/);
$t->post_ok('/account/password' => \%origin => form => { current => 'open sesame', password => 'new sesame pw!', password2 => 'other' })->status_is(400)->text_like('.error' => qr/two copies/);
$t->post_ok('/account/password' => \%origin => form => { current => 'open sesame', password => 'short', password2 => 'short' })->status_is(400)->text_like('.error' => qr/at least 10 characters/);
$t->post_ok('/account/password' => \%origin => form => { current => 'open sesame', password => 'Password123!', password2 => 'Password123!' })->status_is(400)->text_like('.error' => qr/too easy to guess: it is a common word/, 'a common word with digits around it is refused');
ok Hearth::Identity::Password::verify('open sesame', $store->password_hash(1)), '... and the password is unchanged';
$store->create_session(session_id => 'y' x 48, account_id => 1, days => 7, client => 'elsewhere');
$t->post_ok('/account/password' => \%origin => form => { current => 'open sesame', password => 'new sesame pw!', password2 => 'new sesame pw!' })->status_is(302)->header_is(Location => '/account');
ok Hearth::Identity::Password::verify('new sesame pw!', $store->password_hash(1)), 'password changed'; ok !$store->{sessions}{'y' x 48}, 'other sessions signed out'; ok $store->{sessions}{$sid}, 'this one kept';
$t->get_ok('/account')->content_like(qr/Password changed/);
$store->{accounts}{1}{hash} = Hearth::Identity::Password::hash('open sesame');
# not signed in: the account page sends you to the form, and back afterwards
my $t5 = Test::Mojo->new('Hearth::Login::App'); $t5->app->hearth($t->app->hearth); $t5->app->store($store); $t5->ua->max_redirects(0);
$t5->get_ok('/account')->status_is(302)->header_is(Location => '/login?next=%2Faccount');
$t5->get_ok('/login?email=Ann%40Home.test')->status_is(200)->element_exists('input#email[value="ann@home.test"]', '?email= prefills the address (an app\'s login_hint)');
$t5->get_ok('/login?email=nonsense')->status_is(200)->element_exists('input#email[value=""]', '... not when it is no address');
$t5->post_ok('/account/block' => \%origin => form => { address => 'x@ann.home.test' })->status_is(302);

# ---- the admin page: ann has the admin role
$t->get_ok('/account')->text_is('.topbar a[href="/admin"]' => 'Admin', 'the account page links to it for admins, in the top bar');
# the home page: the menu at the left, a box to find an account, the cards -- never a list of every account (it grows for ever)
$t->get_ok('/admin')->status_is(200)->text_like('h1' => qr/^Admin$/)->content_unlike(qr/off\@home\.test/, 'no account listed')->element_exists_not('form[action="/admin/accounts"]', 'the add form lives on the Invite page')
  ->element_exists('#find input[name=email][data-suggest="/admin/accounts/suggest"]', 'the search box, with suggestions')->element_exists('#fleet-summary a[href="/admin/fleet"]', 'the fleet card links to the fleet page')
  ->element_exists('nav.sidenav--page a.sidenav__item.is-active[href="/admin"]', 'Home is the active item')->element_exists('nav.sidenav--page a.sidenav__item[href="/admin/fleet"]')->element_exists('nav.sidenav--page a.sidenav__item[href="/admin/accounts"]')->element_exists('nav.sidenav--page a.sidenav__item[href="/admin/requests"]');
$t5->get_ok('/admin')->status_is(302)->header_is(Location => '/login?next=%2Fadmin');
# add an account
$t->post_ok('/admin/accounts' => \%origin => form => { email => 'Bob@Home.test', name => 'Bob', password => 'bobs password 1' })->status_is(302)->header_is(Location => '/admin/accounts/show?email=bob%40home.test', 'to the new account\'s page');
my ($bob) = grep { $_->{email} eq 'bob@home.test' } values %{ $store->{accounts} };
ok $bob, 'bob created, lowercased'; is $bob->{roles}, 'user', 'a plain user'; ok Hearth::Identity::Password::verify('bobs password 1', $bob->{hash}), 'password hashed';
$t->get_ok('/admin/accounts/show?email=bob%40home.test')->status_is(200)->text_like('.notice' => qr/^bob\@home\.test added\.$/)->text_like('h1' => qr/^bob\@home\.test/)->text_is('h1 small' => 'Bob');
$t->post_ok('/admin/accounts' => \%origin => form => { email => 'bob@home.test', password => 'another pass 12' })->status_is(400)->text_like('.error' => qr/exists already/);
$t->post_ok('/admin/accounts' => \%origin => form => { email => 'nope', password => 'another pass 12' })->status_is(400)->text_like('.error' => qr/not an email address/);
$t->post_ok('/admin/accounts' => \%origin => form => { email => 'c@home.test', password => 'short' })->status_is(400)->text_like('.error' => qr/at least 10 characters/);
$t->post_ok('/admin/accounts' => \%origin => form => { email => 'carol@home.test', password => 'carols password', admin => 1 })->status_is(302);
my ($carol) = grep { $_->{email} eq 'carol@home.test' } values %{ $store->{accounts} }; is $carol->{roles}, 'admin,user', 'admin role on request';
# a plain user cannot see it
my $tb = Test::Mojo->new('Hearth::Login::App'); $tb->app->hearth($t->app->hearth); $tb->app->store($store); $tb->ua->max_redirects(0);
$tb->post_ok('/login' => form => { email => 'bob@home.test', password => 'bobs password 1' })->status_is(302);
$tb->get_ok('/admin')->status_is(403)->content_like(qr/for accounts with the admin role/);
$tb->post_ok('/admin/accounts/status' => \%origin => form => { email => 'ann@home.test', status => 'disabled' })->status_is(403);
$tb->get_ok('/account')->element_exists_not('.topbar a[href="/admin"]', 'no admin link for a plain user');

# ---- the fleet screen: the overview the fleet feature's timer wrote, read from its file; the admin role only
{
    my $dir = File::Temp::tempdir(CLEANUP => 1);
    my $file = "$dir/fleet-overview.json";
    $_->app->fleet_overview_file($file) for $t, $tb, $t5;
    # no file yet: the page says what to do (the admin's words), the JSON is a 404 with the same
    $t->get_ok('/admin/fleet')->status_is(200)->text_like('h1' => qr/The fleet/)->element_exists('#fleet')->content_like(qr/<p class="banner banner--info">No fleet overview yet: no master of this realm has refreshed it\. A master &mdash; a node with a key from <code>sudo hearth fleet key<\/code> and <code>fleet\.nodes<\/code> in its config &mdash; keeps it every minute with <code>hearth-fleet-refresh\.timer<\/code> in the realm's database, and every login node shows it from there\./, 'no overview: the words that say what to do')
      ->element_exists_not('#fleet table', 'and no grid');
    $t->get_ok('/admin/fleet.json')->status_is(404)->json_like('/error' => qr/^no fleet overview yet: no master of this realm has refreshed it \(on a master/);
    $t->get_ok('/admin')->status_is(200)->text_like('#fleet-summary .card__line' => qr/^No fleet overview yet: no master of this realm has refreshed it\./, 'the home page\'s fleet card says the same');
    # the overview: two nodes answering (one with a feature down and one with a problem), one unreachable
    require Hearth::Fleet::Overview;
    my $T = JSON::PP::true; my $F = JSON::PP::false;
    my $u = sub ($u, $st = 'active') { { unit => $u, status => $st, tied => $T } };
    my $ov = Hearth::Fleet::Overview::build(now => time - 20, features => [qw(db login mail web)], from => { hostname => 'node-a', address => '198.51.100.1' }, answers => [
        { node => '198.51.100.1', pin => { name => 'node-a.home.test', hearthd => '0.56.1', last_contact => time - 20 },
          status => { hearth => '0.56.1', hostname => 'node-a', ok => $F, vips => [ { feature => 'web', address => '198.51.100.240', held => $T } ], ram_mb => 1536, ram_avail_mb => 700, disk_avail_mb => 4000, uptime_seconds => 400000, warnings => [],
                      features => [ { name => 'db', enabled => $T, problem => $F, units => [ $u->('postgresql.service') ], warnings => [], cluster => { role => 'replica', leader => 'node-b' } }, { name => 'login', enabled => $T, problem => $F, units => [ $u->('hearth-login.service') ], warnings => [] },
                                    { name => 'mail', enabled => $T, problem => $T, units => [ $u->('postfix.service'), $u->('dovecot.service', 'FAILED') ], warnings => [ 'mail: dovecot.service is not running' ] }, { name => 'web', enabled => $T, problem => $F, units => [ $u->('nginx.service') ], warnings => [] } ] },
          doctor => { healthy => $F, problems => [ 'mail: dovecot.service FAILED' ] } },
        { node => '198.51.100.2', pin => { name => 'node-b.home.test', hearthd => '0.56.1', last_contact => time - 20 },
          status => { hearth => '0.56.1', hostname => 'node-b', ok => $F, vips => [ { feature => 'web', address => '198.51.100.240', held => $F } ], warnings => [],
                      features => [ { name => 'web', enabled => $T, problem => $T, units => [ $u->('nginx.service') ], warnings => [ 'web: site drive has no certificate' ] } ] },
          doctor => { healthy => $F, problems => [ 'web: site drive has no certificate' ] } },
        { node => '198.51.100.3', pin => { name => 'node-c.home.test', hearthd => '0.55.0', last_contact => time - 90000 }, status => { error => 'no listener on 198.51.100.3:8470 (sudo hearth enable fleet there, then hearth fleet allow "<this line>" --from <this address>)' }, doctor => {} },
    ]);
    Hearth::Fleet::Overview::write($ov, $file);
    $t->get_ok('/admin/fleet')->status_is(200)->element_exists('#fleet table.fleet__grid', 'the grid')
      ->text_is('#fleet thead th:nth-child(1)' => 'Node')->text_is('#fleet thead th:nth-child(2)' => 'db')->text_is('#fleet thead th:nth-child(5)' => 'web', 'one column per feature, manifest order')
      ->text_is('#fleet tbody tr:nth-child(1) .fleet__name' => 'node-a')->text_like('#fleet tbody tr:nth-child(1) td.fleet__host small' => qr/^198\.51\.100\.1 . hearthd 0\.56\.1 . up 4 d . RAM 700 of 1536 MB free . disk 4000 MB free$/, 'the host cell: address, version, uptime, RAM, disk')
      ->text_is('#fleet tbody tr:nth-child(1) td.fleet__host .pill--ok' => 'up')->text_is('#fleet tbody tr:nth-child(1) td.fleet__host .pill--error' => 'not healthy')
      ->text_is('#fleet tbody tr:nth-child(1) td.fleet__cell--down' => 'down')->element_exists('#fleet tbody tr:nth-child(1) td.fleet__cell--down[title*="dovecot.service FAILED"]', 'the words on hover')
      ->element_count_is('#fleet tbody tr:nth-child(1) td.fleet__cell--ok', 3, 'three ok cells')->text_is('#fleet tbody tr:nth-child(1) td.fleet__cell--ok:nth-child(2) .fleet__role' => 'replica', 'the db cell says what the member is')
      ->text_is('#fleet tbody tr:nth-child(2) td.fleet__cell--problem' => 'problem')->element_count_is('#fleet tbody tr:nth-child(2) td.fleet__cell--off', 3, 'node-b: three features off')
      ->element_exists('#fleet tbody tr:nth-child(3).fleet__node--unreachable')->text_is('#fleet tbody tr:nth-child(3) .fleet__name' => 'node-c', 'the unreachable node, named from its pin')
      ->text_like('#fleet tbody tr:nth-child(3) td.fleet__unreachable' => qr/^UNREACHABLE: no listener on 198\.51\.100\.3:8470/)->element_exists('#fleet tbody tr:nth-child(3) td.fleet__unreachable[colspan="4"]', 'one red row across the grid')
      ->text_like('#fleet tbody tr:nth-child(3) td.fleet__host small' => qr/hearthd 0\.55\.0 . last seen 25 h ago$/, 'what the pin knew of it, and when it was last seen')
      ->text_is('#fleet .fleet__stats .stat:nth-child(1) .stat__value' => '3')->text_is('#fleet .fleet__stats .stat--bad:nth-child(2) .stat__value' => '2 of 3')->text_is('#fleet .fleet__stats .stat:nth-child(3) .stat__value' => '2', 'the headline numbers: nodes, reachable, features with problems')
      ->content_like(qr/<li><b>node-a<\/b>: mail: DOWN -- dovecot\.service FAILED; dovecot\.service is not running<\/li>/)->content_like(qr/<li><b>node-c<\/b>: UNREACHABLE: no listener on 198\.51\.100\.3:8470/, 'the words under the table')
      ->element_count_is('#fleet .fleet__cards .fleet__card', 3, 'one card per node for a phone')->element_count_is('#fleet .fleet__cards .fleet__card:nth-child(1) .fleet__chip', 4)->text_is('#fleet .fleet__cards .fleet__card:nth-child(1) .fleet__chip--down' => 'mail: down')
      ->element_exists('#fleet[data-src="/admin/fleet?fragment=1"]')->text_like('#fleet .fleet__age' => qr/^from node-a, 2\d s ago$/, 'the age line: whose it is')->element_exists('#fleet .fleet__age[title="read from the file on this node"]', 'and where it was read from')->element_exists_not('#fleet .banner--warn', 'fresh: no stale banner');
    # the fragment the page fetches every 30 s: the grid alone, no layout
    # the second block: each node and its hearthd; who is behind
    # the third block: the floating addresses -- which feature, where it is, who holds it, who is in the pool
    $t->get_ok('/admin/fleet')->status_is(200)->element_exists('#fleet #fleet-pools table.fleet__ptable', 'the floating addresses block')
      ->text_is('#fleet-pools tbody tr:nth-child(1) td:nth-child(1) b' => 'web')->text_is('#fleet-pools tbody tr:nth-child(1) td:nth-child(2)' => '198.51.100.240')
      ->text_like('#fleet-pools tbody tr:nth-child(1) td:nth-child(3)' => qr/^\s*node-a\s*$/, 'held by node-a')->text_is('#fleet-pools tbody tr:nth-child(1) td:nth-child(4)' => 'node-a, node-b', 'the pool: both nodes that report the vip')
      ->element_exists_not('#fleet-pools .pill--error', 'one holder: nothing red');
    $t->get_ok('/admin/fleet?fragment=1&compact=1')->element_exists_not('#fleet-pools', 'compact (the admin page): no pools block');
    $t->get_ok('/admin/fleet')->status_is(200)->element_exists('#fleet #fleet-versions table.fleet__vtable', 'the versions block under the grid')
      ->text_like('#fleet .fleet__versions-line--warn' => qr/^2 versions in the fleet: 0\.56\.1 on node-a, node-b; 0\.55\.0 on node-c /, 'which version runs where, newest first')
      ->element_count_is('#fleet .fleet__vtable tbody tr', 3)->text_is('#fleet .fleet__vtable tbody tr:nth-child(1) td:nth-child(2)' => '198.51.100.1')
      ->text_like('#fleet .fleet__vtable tbody tr:nth-child(1) td:nth-child(3)' => qr/^0\.56\.1\s*$/)->text_like('#fleet .fleet__vtable tbody tr:nth-child(1) td:nth-child(4)' => qr/^up 4 d/)
      ->text_is('#fleet .fleet__vtable tbody tr:nth-child(3) td:nth-child(3) .pill--warn' => 'behind', 'the node on the older version')->text_is('#fleet .fleet__vtable tbody tr:nth-child(3) td:nth-child(3) .pill--error' => 'DOWN')
      ->text_like('#fleet .fleet__vtable tbody tr:nth-child(3) td:nth-child(5)' => qr/^25 h ago$/, 'last answered');
    $t->get_ok('/admin/fleet?fragment=1&compact=1')->element_exists_not('#fleet-versions', 'compact (the admin page): no versions block');
    $t->get_ok('/admin/fleet?fragment=1')->status_is(200)->header_is('Cache-Control' => 'no-store')->content_unlike(qr/<html/)->content_like(qr/^\s*<section class="panel fleet" id="fleet"/)->element_exists('#fleet table.fleet__grid')->element_exists('#fleet .fleet__problems');
    $t->get_ok('/admin/fleet?fragment=1&compact=1')->status_is(200)->element_exists_not('#fleet .fleet__problems', 'compact: no words under the table')->element_exists('#fleet[data-src="/admin/fleet?fragment=1&compact=1"]');
    # the JSON, with its age
    $t->get_ok('/admin/fleet.json')->status_is(200)->header_is('Cache-Control' => 'no-store')->json_is('/summary/nodes' => 3)->json_is('/nodes/0/features/mail/state' => 'down')->json_is('/nodes/2/reachable' => JSON::PP::false)->json_is('/stale' => JSON::PP::false)->json_like('/age_seconds' => qr/^2\d$/);
    # the compact grid on the admin page: the table and the numbers, the link to the page, no word list
    $t->get_ok('/admin')->status_is(200)->element_exists_not('#fleet table', 'no grid on the home page')->text_like('#fleet-summary .card__line' => qr/^3 nodes, 2 reachable, 2 features with problems/, 'the home card: the numbers')
      ->element_exists('#fleet-summary ul#problems', 'and the problems')->content_like(qr/<li><b>node-a<\/b>: mail: DOWN/)->content_like(qr/<li><b>node-c<\/b>: UNREACHABLE: no listener/);
    # stale: older than three minutes
    Hearth::Fleet::Overview::write({ %$ov, generated_at => time - 600 }, $file);
    $t->get_ok('/admin/fleet')->status_is(200)->content_like(qr/<p class="banner banner--warn">This overview is 10 min old: no master has refreshed it since \d{4}-\d\d-\d\d \d\d:\d\d:\d\d \(the last was node-a\) &mdash; check <code>hearth-fleet-refresh\.timer<\/code> on the masters \(<code>journalctl -u hearth-fleet-refresh<\/code>\)\.<\/p>/, 'stale is said: since when, and whose it was')->element_exists('#fleet .fleet__age.is-stale');
    $t->get_ok('/admin/fleet.json')->json_is('/stale' => JSON::PP::true);
    # a plain user: 403; a stranger: to the form and back
    $tb->get_ok('/admin/fleet')->status_is(403)->content_like(qr/for accounts with the admin role/); $tb->get_ok('/admin/fleet.json')->status_is(403);
    $t5->get_ok('/admin/fleet')->status_is(302)->header_is(Location => '/login?next=%2Fadmin%2Ffleet'); $t5->get_ok('/admin/fleet.json')->status_is(302);
    # the realm's database carries the overview (Hearth::Fleet::Store through the login's own handle; a fake here): a
    # fresh row wins over the file, an old one loses to a fresher file, and the page says whose it is and whence
    {
        package FakeFleetStore; sub new { bless { row => $_[1] }, $_[0] } sub dbh ($self) { $self } sub row ($self) { return $self->{row} }
    }
    my $dbov = { %$ov, generated_at => time - 5, from => { %{ $ov->{from} }, hostname => 'node-b' }, written_by => 'node-b', written_at => time - 5 };
    $t->app->fleet_store(FakeFleetStore->new({ json => JSON::PP->new->encode($dbov), by_host => 'node-b', written_at => time - 5 }));
    $t->get_ok('/admin/fleet')->status_is(200)->text_like('#fleet .fleet__age' => qr/^from node-b, \d s ago$/, 'a fresh row in the realm\'s database: shown, and whose it is')
      ->element_exists('#fleet .fleet__age[title="read from the realm\'s database"]', 'and whence')->element_exists_not('#fleet .banner--warn', 'fresh');
    $t->get_ok('/admin/fleet.json')->status_is(200)->json_is('/source' => 'database')->json_is('/written_by' => 'node-b')->json_is('/stale' => JSON::PP::false);
    $t->get_ok('/admin')->status_is(200)->text_like('#fleet-summary .card__line' => qr/^3 nodes, 2 reachable, 2 features with problems/, 'the home card reads the same overview');
    $t->app->fleet_store(FakeFleetStore->new({ json => JSON::PP->new->encode({ %$dbov, generated_at => time - 900, written_at => time - 900 }), by_host => 'node-b', written_at => time - 900 }));
    $t->get_ok('/admin/fleet.json')->status_is(200)->json_is('/source' => 'file', 'a row older than three refreshes: the fresher file wins')->json_is('/stale' => JSON::PP::true, '... stale itself here');
    $t->app->fleet_store(FakeFleetStore->new(undef));
    unlink $file;
    $t->get_ok('/admin/fleet')->status_is(200)->content_like(qr/No fleet overview yet: no master of this realm has refreshed it/, 'no row, no file: the words');
    $t->app->fleet_store(undef);
    $_->app->fleet_overview_file("$dir/none.json") for $t, $tb, $t5;
}
# disable / enable bob (his session goes), set his password, roles
$t->post_ok('/admin/accounts/status' => \%origin => form => { email => 'bob@home.test', status => 'disabled' })->status_is(302);
is $bob->{status}, 'disabled', 'disabled'; $tb->get_ok('/whoami')->status_is(401);
$t->post_ok('/admin/accounts/status' => \%origin => form => { email => 'bob@home.test', status => 'active' })->status_is(302); is $bob->{status}, 'active', 'enabled again';
$t->post_ok('/admin/accounts/status' => \%origin => form => { email => 'ann@home.test', status => 'disabled' })->status_is(400)->text_like('.error' => qr/You cannot suspend your own account from here\./);
$t->post_ok('/admin/accounts/status' => \%origin => form => { email => 'bob@home.test', status => 'deleted' })->status_is(400)->text_like('.error' => qr/status must be active, disabled or archived\./, 'deleted is the Delete action\'s, with the address typed');
$t->post_ok('/admin/accounts/status' => \%origin => form => { email => 'nobody@home.test', status => 'disabled' })->status_is(400)->text_like('.error' => qr/No such account/);
$store->create_session(session_id => 'b' x 48, account_id => $bob->{account_id}, days => 7, client => 'x');
$t->post_ok('/admin/accounts/password' => \%origin => form => { email => 'bob@home.test', password => 'reset by admin 1' })->status_is(302);
ok Hearth::Identity::Password::verify('reset by admin 1', $bob->{hash}), 'password reset'; ok !$store->{sessions}{'b' x 48}, 'his sessions signed out';
$t->post_ok('/admin/accounts/password' => \%origin => form => { email => 'bob@home.test', password => 'short' })->status_is(400);
$t->post_ok('/admin/accounts/role' => \%origin => form => { email => 'bob@home.test', role => 'admin', action => 'grant' })->status_is(302); is $bob->{roles}, 'admin,user', 'admin granted';
is_deeply $store->{grants}[-1][2], { admin_second_factor => 0 }, 'the page tells the store whether the realm asks its administrators for the factor (switched off in this config)'; ok !$bob->{second_factor_required}, 'switched off: the role brings no mark';
$t->post_ok('/admin/accounts/role' => \%origin => form => { email => 'bob@home.test', role => 'admin', action => 'revoke' })->status_is(302); is $bob->{roles}, 'user', 'admin revoked';
$t->post_ok('/admin/accounts/role' => \%origin => form => { email => 'bob@home.test', role => 'root', action => 'grant' })->status_is(400)->text_like('.error' => qr/Unknown role/);
$t->post_ok('/admin/accounts/role' => \%origin => form => { email => 'ann@home.test', role => 'admin', action => 'revoke' })->status_is(400)->text_like('.error' => qr/cannot take the admin role from your own account/);
$t->post_ok('/admin/accounts' => form => { email => 'd@home.test', password => 'dddddddddddd' })->status_is(403);   # no Origin: not from a page of ours
delete $store->{accounts}{ $_->{account_id} } for grep { $_->{email} =~ /^(bob|carol)@/ } values %{ $store->{accounts} };
# logout
$t->post_ok('/logout')->status_is(302)->header_is(Location => '/login');
ok !exists $store->{sessions}{$sid}, 'session deleted'; is $store->{audit}[-1], 'logout', 'logout audited';
my $gone = $t->tx->res->cookie('hearth_session'); ok $gone && $gone->value eq '' && $gone->expires <= time, 'cookie cleared';
$t->get_ok('/whoami')->status_is(401);
# healthz when the database is down
{ no warnings 'redefine'; local *FakeStore::count_sessions = sub { die "down\n" }; $t->get_ok('/healthz')->status_is(503)->json_is('/db' => 'error') }
# the throttle: ten failures for an address (or from a client) in 15 minutes, then 429 even with the right password
{
    my $t6 = Test::Mojo->new('Hearth::Login::App'); $t6->app->hearth({ base_domain => 'home.test', features => { login => { max_failures => 3 } } }); $t6->app->store($store); $t6->ua->max_redirects(0);
    $store->{failures} = [];
    $t6->post_ok('/login' => form => { email => 'ann@home.test', password => 'wrong' })->status_is(401) for 1 .. 3;
    $t6->post_ok('/login' => form => { email => 'ann@home.test', password => 'open sesame' })->status_is(429)->header_is('Retry-After' => 900)->text_like('.error' => qr/Too many failed sign-ins/);
    is $store->{audit}[-1], 'login.throttled:ann@home.test', 'throttling audited';
    # another address from the same client is throttled too (the fake counts the client)
    $t6->post_ok('/login' => form => { email => 'off@home.test', password => 'x' })->status_is(429);
    # behind nginx the client is whoever X-Forwarded-For names, not nginx itself: another visitor is not throttled
    $t6->post_ok('/login' => { 'X-Forwarded-For' => '203.0.113.77' } => form => { email => 'off@home.test', password => 'x' })->status_is(401);
    is $store->{failures}[-1][1], '203.0.113.77', 'the failure is recorded against the forwarded address';
    # once the failures age out, sign-in works again
    $store->{failures} = [];
    $t6->post_ok('/login' => form => { email => 'ann@home.test', password => 'open sesame' })->status_is(302);
}

# ---- the shared cookie-signing secret: from /etc/hearth/secrets/login.secret when it is there (every login node of
# the realm has the same one, so a form one node renders is accepted by another), random for this process otherwise
my $d = tempdir(CLEANUP => 1);
mkdir "$d/secrets"; chmod 0700, "$d/secrets"; spew_atomic("$d/secrets/db.password", "pw\n", 0600);
$ENV{HEARTH_SECRETS_DIR} = "$d/secrets";
{
    my $ts = Test::Mojo->new('Hearth::Login::App'); $ts->app->hearth($t->app->hearth);
    is $ts->app->secret_file, "$d/secrets/login.secret", 'the secret file is in the secrets directory';
    like $ts->app->secrets->[0], qr/^[A-Za-z0-9]{32}$/, 'no file: a random secret for this process';
    isnt $ts->app->secrets->[0], $t->app->secrets->[0], '... another process, another secret';
    spew_atomic("$d/secrets/login.secret", "shared-secret-for-the-pool\n", 0640);
    my $ta = Test::Mojo->new('Hearth::Login::App'); $ta->app->hearth($t->app->hearth);
    my $tb = Test::Mojo->new('Hearth::Login::App'); $tb->app->hearth($t->app->hearth);
    is_deeply $ta->app->secrets, ['shared-secret-for-the-pool'], 'with the file: its content (trailing newline dropped)';
    is_deeply $tb->app->secrets, $ta->app->secrets, 'two daemons, one secret: a form rendered by one is accepted by the other';
    # the Mojolicious session cookie (the form's CSRF token, flash notices) one daemon signs, the other reads
    require Mojo::Cookie::Request;
    my $ca = $ta->app->build_controller; $ca->session(pool => 'shared'); $ta->app->sessions->store($ca);
    my ($ck) = grep { $_->name eq 'mojolicious' } @{ $ca->res->cookies };
    ok $ck, 'a session cookie signed by the first';
    my $cb = $tb->app->build_controller; $cb->req->cookies(Mojo::Cookie::Request->new(name => $ck->name, value => $ck->value)); $tb->app->sessions->load($cb);
    is $cb->session('pool'), 'shared', 'read by the second: the same secret';
    my $cs = $ts->app->build_controller; $cs->req->cookies(Mojo::Cookie::Request->new(name => $ck->name, value => $ck->value)); $ts->app->sessions->load($cs);
    is $cs->session('pool'), undef, 'not by a daemon with a secret of its own';
    chmod 0, "$d/secrets/login.secret";
    SKIP: {
        skip 'root reads anything', 3 if $> == 0;
        my $tu = Test::Mojo->new('Hearth::Login::App'); $tu->app->hearth($t->app->hearth);
        like $tu->app->secrets->[0], qr/^[A-Za-z0-9]{32}$/, 'unreadable file: random for this process, no death';
        my @warn; $tu->app->log->level('warn')->unsubscribe('message')->on(message => sub ($log, $level, @lines) { push @warn, "@lines" if $level eq 'warn' });   # Mojolicious quiets the log under a test harness; nothing to stderr
        is $tu->app->shared_secret, undef, 'no shared secret while the file cannot be read';
        like "@warn", qr/^cannot read the shared login secret \Q$d\E\/secrets\/login\.secret \(cannot read secret file .*: Permission denied\): signing with a random one for this process; sudo hearth apply makes it readable by the hearth group$/, 'and says so in the log';
    }
    chmod 0640, "$d/secrets/login.secret";
}

# ---- the CLI-side module
my (@cmds, %health);
my $runner = sub (@cmd) { pop @cmd if ref $cmd[-1]; push @cmds, join ' ', @cmd; return (0, '', '') };
my $http = sub ($url) { return $health{res} // { success => 0, status => 599, reason => 'Internal Exception', content => 'Connection refused' } };
require Hearth::Config;
spew_atomic("$d/hearth.conf", "base_domain: home.test\n");
my $cfg = Hearth::Config->new(conf_path => "$d/hearth.conf");
my $cli = bless { out => \*STDOUT, err => \*STDERR, opt => {}, config => $cfg }, 'Hearth::CLI';
my $mod = Hearth::Login->new(cli => $cli, name => 'login', config => $cfg, fcfg => { enabled => 1 }, runner => $runner, http => $http);
$mod->{wait_tries} = 2;   # tests must not wait 10 s for a daemon that is not there
is_deeply [ $mod->http_sites ], [ { name => 'login', host => 'login', proxy => 'http://127.0.0.1:8081', metrics => 'http://127.0.0.1:8081', limit => Hearth::Login::LIMIT() }, { name => 'account', host => 'account', proxy => 'http://127.0.0.1:8081', extra => "    location = / { return 302 /account; }\n", limit => Hearth::Login::ACCOUNT_LIMIT() } ], 'brings the login site (and says where /metrics goes) and the account site, where / is the account page and the phone app\'s connect page and QR are limited';
is Hearth::Login::ACCOUNT_LIMIT()->{paths}{'/app/qr'}{zone}, Hearth::Login::LIMIT()->{paths}{'/oauth/token'}{zone}, 'the QR shares the sign-in zone (one zone, one rate)';
is $mod->status_text, 'not answering', 'status text when down';
like join("\n", @{ $mod->check->{notes} }), qr/needs the database/, 'note without a database';
{
    # hearth login apps | app remove <client_id>: the terminal's door to the registered OAuth apps (what the admin page and the
    # API's admin/oauth-clients show), over the identity store; the realm's own clients are never removed here
    package FakeAppStore {
        sub new { bless { apps => [ { client_id => 'app_one', name => 'Claude', kind => 'app', public => 1, redirect_uris => ['http://127.0.0.1:1/cb'], created_at => '2026-12-25 10:00:00+00', last_used_at => '2026-12-25 11:00:00+00', accounts => 2, tokens => 3 } ], removed => [] }, shift }
        sub oauth_apps ($s) { return [ @{ $s->{apps} } ] }
        sub oauth_client ($s, $id) { return $id eq 'suite_webmail' ? { client_id => $id, name => 'webmail', kind => 'suite' } : (grep { $_->{client_id} eq $id } @{ $s->{apps} })[0] }
        sub remove_oauth_app ($s, $id, %o) { push @{ $s->{removed} }, [ $id, $o{via} ]; $s->{apps} = [ grep { $_->{client_id} ne $id } @{ $s->{apps} } ]; return 1 }
    }
    require Hearth::CLI;   # the test's $cli is a bare blessed hash; the verbs print through Hearth::CLI::say
    # the real path first: the login opens the database as the other modules do (0.102.1 shipped the verbs without a dbh of
    # its own and `hearth login apps` died "Can't locate object method dbh" on a live node), and builds the store on it
    { local $mod->{connect} = sub ($cfg) { return 'dbh-of-the-test' }; local $mod->{dbh}; local $mod->{identity};
      is $mod->dbh, 'dbh-of-the-test', 'dbh: the module opens the realm database (a test hands its connect)';
      isa_ok $mod->identity, 'Hearth::Identity::Store', 'identity: the store on it'; }
    my $fake = FakeAppStore->new; $mod->{identity} = $fake;
    my $run = sub (@argv) { my ($m, @a) = @argv; my $o = ''; open my $fh, '>', \$o; my $saved = $mod->{cli}{out}; $mod->{cli}{out} = $fh; my $rc = eval { $mod->$m(@a) }; my $x = $@; close $fh; $mod->{cli}{out} = $saved; return ($rc, $o, $x) };
    my ($rc, $out, $x) = $run->('cmd_apps');
    is($rc, 0, 'hearth login apps') or diag "died: $x"; like $out, qr/^CLIENT ID\s+NAME\s+KIND\s+ACCOUNTS\s+TOKENS\s+REGISTERED\s+LAST USED\s+REDIRECT$/m, 'the table head';
    like $out, qr/^app_one\s+Claude\s+public\s+2\s+3\s+2026-12-25 10:00\s+2026-12-25 11:00\s+http:\/\/127\.0\.0\.1:1\/cb$/m, 'one row per app, its counts and redirect';
    (undef, undef, my $err) = $run->('cmd_app', 'remove', 'app_none'); like $err, qr/^hearth login app remove: no OAuth client app_none \(hearth login apps lists them\)$/, 'an unknown id';
    (undef, undef, $err) = $run->('cmd_app', 'remove', 'suite_webmail'); like $err, qr/one of the realm's own clients .* not removed here/, 'a feature\'s own client is refused';
    (undef, undef, $err) = $run->('cmd_app', 'drop', 'app_one'); like $err, qr/^usage: hearth login app remove <client_id>$/, 'the one word is remove';
    ($rc, $out) = $run->('cmd_app', 'remove', 'app_one');
    is $rc, 0, 'remove'; like $out, qr/^removed Claude \(app_one\): 2 account\(s\) disconnected, their tokens revoked$/m, 'says what went';
    is_deeply $fake->{removed}, [ [ 'app_one', 'cli' ] ], 'the store removed it, via cli (audited app.removed)';
    ($rc, $out) = $run->('cmd_apps'); like $out, qr/^no apps registered/, 'and the list is empty after';
    delete $mod->{identity};
}
{
    # the fleet screen's overview: none, or none for five minutes, is a note here -- the masters' timer is the thing to look at
    local $ENV{HEARTH_FLEET_OVERVIEW} = "$d/fleet-overview.json";
    like join("\n", @{ $mod->check->{notes} }), qr/^no fleet overview yet: no master of this realm has refreshed it \(the admin page shows the grid once one has; hearth fleet key and fleet\.nodes on a node make it a master\)$/m, 'no overview anywhere: a note';
    require Hearth::Fleet::Overview;
    Hearth::Fleet::Overview::write({ features => [], nodes => [], summary => {}, generated_at => time - 20, written_by => 'node-a' }, "$d/fleet-overview.json");
    unlike join("\n", @{ $mod->check->{notes} }), qr/fleet overview/, 'a fresh one: nothing to say';
    Hearth::Fleet::Overview::write({ features => [], nodes => [], summary => {}, generated_at => time - 900, written_by => 'node-a' }, "$d/fleet-overview.json");
    like join("\n", @{ $mod->check->{notes} }), qr/^no master has refreshed the fleet overview since \d{4}-\d\d-\d\d \d\d:\d\d:\d\d \(15 min ago, last by node-a\): check hearth-fleet-refresh\.timer on the masters$/m, 'one over five minutes old: the note names the masters\' timer';
    is_deeply [ grep { /fleet overview/ } @{ $mod->check->{problems} } ], [], '... a note, never a problem of this node';
}
SKIP: {
    skip 'the hearth group exists on this machine', 3 if getgrnam('hearth');
    my @ch = $mod->prepare;
    like "@ch", qr/created group hearth/, 'prepare creates the group'; like "@ch", qr/created user hearth-login/, 'and the user';
    like "@cmds", qr/groupadd --system (?:--gid \d+ )?hearth.*useradd --system --gid hearth .* hearth-login/, 'via groupadd/useradd';
}
eval { $mod->reconcile }; like $@, qr/^hearth-login is not answering on http:\/\/127\.0\.0\.1:8081 \(HTTP 599 Internal Exception: Connection refused; journalctl -u hearth-login\.service\)/, 'a daemon that never answers is an error of the apply, not silence';
# prepare makes the shared secret once (hearth export carries it), and keeps it readable by the daemon's group
unlink "$d/secrets/login.secret";
like join("\n", @{ $mod->check->{notes} }), qr/^no shared login secret yet \(\Q$d\E\/secrets\/login\.secret; hearth apply makes one\)$/m, 'check notes a missing secret';
my @pch = $mod->prepare;
like "@pch", qr/made the login secret \(\Q$d\E\/secrets\/login\.secret; hearth export carries it to the other login nodes\)/, 'prepare makes it';
ok -f "$d/secrets/login.secret", 'the file'; like Hearth::Util::read_secret("$d/secrets/login.secret"), qr/^[A-Za-z0-9_-]{64}$/, '64 random characters';
my $made = Hearth::Util::read_secret("$d/secrets/login.secret");
@pch = $mod->prepare;
unlike "@pch", qr/made the login secret/, 'a second prepare keeps it'; is Hearth::Util::read_secret("$d/secrets/login.secret"), $made, 'unchanged';
SKIP: {
    skip 'no hearth group on this machine: the mode fix needs it', 2 unless getgrnam('hearth');
    chmod 0600, "$d/secrets/login.secret";
    like join(' ', $mod->prepare), qr/login secret readable by the hearth group \(0640 root:hearth\)/, 'the mode fixed';
    is((stat "$d/secrets/login.secret")[2] & 0777, 0640, '0640');
}
unlike join("\n", @{ $mod->check->{notes} }), qr/no shared login secret/, 'no note once it is there';
$health{res} = { success => 1, status => 200, reason => 'OK', content => '{"ok":true,"hearthd":"0.0.1","db":"ok"}' };
@cmds = ();
like join(' ', $mod->reconcile), qr/restarted hearth-login \(ran 0\.0\.1, now \Q$Hearth::VERSION\E\)/, 'an old daemon is restarted (and answers again)';
like "@cmds", qr/systemctl --no-ask-password restart -- hearth-login\.service/, 'restart command';
$health{res}{content} = qq({"ok":true,"hearthd":"$Hearth::VERSION","db":"ok"});
is_deeply [ $mod->reconcile ], [], 'current daemon left alone';
# the configuration a daemon runs with (gap 13 of the 32-node build: theme.sites was changed, hearth apply ran, and the drive
# daemon rendered the old two tiles until somebody restarted it by hand): every apply records the part of the config the daemon
# reads, and restarts it when that changed since -- naming the keys
{
    local $ENV{HEARTH_DAEMON_STATE} = "$d/daemons";
    my $login = sub { my $c = Hearth::Config->new(conf_path => "$d/hearth.conf"); my $m = Hearth::Login->new(cli => bless({ out => \*STDOUT, err => \*STDERR, opt => {}, config => $c }, 'Hearth::CLI'), name => 'login', config => $c, fcfg => $c->feature('login'), runner => $runner, http => $http); $m->{wait_tries} = 2; $m };
    @cmds = ();
    is_deeply [ $login->()->reconcile ], [], 'the first apply that records: nothing to restart'; ok -f "$d/daemons/login.config.json", 'the configuration the daemon runs with is recorded';
    spew_atomic("$d/hearth.conf", "base_domain: home.test\ntheme:\n  sites:\n    - { href: '//drive.home.test/', label: Drive, icon: drive }\n");
    @cmds = ();
    like join(' ', $login->()->reconcile), qr/^restarted hearth-login \(its configuration changed: theme\)$/, 'theme.sites changed: the daemon is restarted at the next apply, the key named';
    like "@cmds", qr/systemctl --no-ask-password restart -- hearth-login\.service/, 'the restart command';
    @cmds = (); is_deeply [ $login->()->reconcile ], [], 'once'; unlike "@cmds", qr/restart/, 'no second restart';
    # another feature coming on is a launcher tile: a restart; its own settings are not this daemon's business
    spew_atomic("$d/hearth.conf", "base_domain: home.test\ntheme:\n  sites:\n    - { href: '//drive.home.test/', label: Drive, icon: drive }\nfeatures:\n  notes:\n    enabled: true\n    listen: http://127.0.0.1:9001\n");
    like join(' ', $login->()->reconcile), qr/^restarted hearth-login \(its configuration changed: features\)$/, 'another feature enabled: a restart (the launcher)';
    spew_atomic("$d/hearth.conf", "base_domain: home.test\ntheme:\n  sites:\n    - { href: '//drive.home.test/', label: Drive, icon: drive }\nfeatures:\n  notes:\n    enabled: true\n    listen: http://127.0.0.1:9002\n");
    @cmds = (); is_deeply [ $login->()->reconcile ], [], 'that feature\'s own listen address changed: not this daemon\'s business, no restart';
    spew_atomic("$d/hearth.conf", "base_domain: home.test\ntheme:\n  sites:\n    - { href: '//drive.home.test/', label: Drive, icon: drive }\nfeatures:\n  notes:\n    enabled: true\n    listen: http://127.0.0.1:9002\nfleet:\n  masters:\n    - { key: 'hearth-key ed25519 AAAA ops', from: ['10.0.0.9'] }\n");
    is_deeply [ $login->()->reconcile ], [], 'hearth fleet allow (fleet.masters) does not restart a daemon';
    spew_atomic("$d/hearth.conf", "base_domain: home.test\ntheme:\n  sites:\n    - { href: '//drive.home.test/', label: Drive, icon: drive }\nfeatures:\n  notes:\n    enabled: true\n  login:\n    enabled: true\n    smtp: 10.0.0.11:25\nfleet:\n  masters:\n    - { key: 'hearth-key ed25519 AAAA ops', from: ['10.0.0.9'] }\n");
    like join(' ', $login->()->reconcile), qr/^restarted hearth-login \(its configuration changed: features\)$/, 'the daemon\'s own block changed (features.login.smtp): a restart';
    # a dry run says, runs nothing, records nothing
    spew_atomic("$d/hearth.conf", "base_domain: home.test\n");
    { my $m = $login->(); local $m->{cli}{opt}{'dry-run'} = 1; @cmds = ();
      like join(' ', $m->reconcile), qr/^restarted hearth-login \(its configuration changed: features, theme\)$/, 'dry run reports the restart, every changed key named (fleet.masters alone is no key of the view)'; unlike "@cmds", qr/restart/, 'and does not run it' }
    like join(' ', $login->()->reconcile), qr/^restarted hearth-login \(its configuration changed: /, 'a dry run recorded nothing: the real apply restarts';
    is_deeply [ $login->()->reconcile ], [], 'and then it is recorded';
}
is $mod->status_text, 'answering on 127.0.0.1:8081', 'status text when up';
is_deeply $mod->check->{problems}, [], 'healthy: no problem';
# the daemon answers 503: it lost its database -> a problem, and reconcile restarts it
$health{res} = { success => 0, status => 503, reason => 'Service Unavailable', content => qq({"ok":false,"hearthd":"$Hearth::VERSION","db":"error"}) };
my $h503 = $mod->health;
ok $h503->{answers} && !$h503->{up} && $h503->{db} eq 'error', 'a 503 answers but is not up'; like $h503->{error}, qr/HTTP 503 Service Unavailable \(db error\)/, 'error text';
like join("\n", @{ $mod->check->{problems} }), qr/answers but its database is error/, 'a problem for doctor';
@cmds = ();
like join(' ', $mod->reconcile), qr/^restarted hearth-login \(its database connection was down \(error\)/, 'reconcile restarts it';
like "@cmds", qr/systemctl --no-ask-password restart -- hearth-login\.service/, 'the restart command';
$health{res} = { success => 1, status => 200, reason => 'OK', content => qq({"ok":true,"hearthd":"$Hearth::VERSION","db":"ok"}) };
# the app re-makes its store when the database handle is dead
{
    package DeadDbh; sub new { bless { alive => 1 }, shift } sub ping ($self) { $self->{alive} }
    package StoreWithDbh; sub new ($class, $dbh) { bless { dbh => $dbh }, $class } sub dbh ($self) { $self->{dbh} }
}
{
    my $app = Hearth::Login::App->new;
    my $dbh = DeadDbh->new; my $s1 = StoreWithDbh->new($dbh);
    $app->store($s1);
    is $app->store, $s1, 'a live handle: the same store';
    $dbh->{alive} = 0;
    no warnings qw(redefine once);
    my $made = 0;
    local *Hearth::DB::Client::connect = sub { $made++; DeadDbh->new };
    $app->hearth({ base_domain => 'home.test', database => {} });
    my $s2 = $app->store;
    isnt $s2, $s1, 'a dead handle: a new store'; is $made, 1, 'reconnected once'; is $app->store, $s2, 'and kept while it pings';
}

# ---- forgotten passwords and invitations: one-time links, mailed through a fake transport
{
    require Hearth::Mailer;
    my @mails; my $refuse = 0;
    my $tf = Test::Mojo->new('Hearth::Login::App'); $tf->app->hearth($t->app->hearth); $tf->app->store($store); $tf->ua->max_redirects(0);
    $tf->app->mailer(Hearth::Mailer->new(from => 'noreply@home.test', transport => sub ($from, $to, $msg) { die "connection refused\n" if $refuse; push @mails, { from => $from, to => $to, msg => $msg }; 1 }));
    $tf->get_ok('/login')->status_is(200)->element_exists('a[href=/forgot]', 'the sign-in form links to /forgot');
    $tf->get_ok('/forgot')->status_is(200)->text_like('h1' => qr/Forgot your password/)->element_exists('input[name=email]');
    my $before = scalar keys %{ $store->{tokens} // {} };
    $tf->post_ok('/forgot' => { Host => 'login.home.test', 'X-Forwarded-Proto' => 'https' } => form => { email => 'Ann@home.test' })->status_is(200)->text_like('.notice' => qr/If ann\@home\.test has an account here, a message with a link is on its way\. The link works for 2 hours\./);
    is scalar(keys %{ $store->{tokens} }), $before + 1, 'a token made'; is scalar @mails, 1, 'one mail sent';
    is $mails[0]{to}, 'ann@home.test', 'to the account'; is $mails[0]{from}, 'noreply@home.test', 'from noreply';
    like $mails[0]{msg}, qr/^Subject: Reset your password at home\.test\r$/m, 'subject'; my ($link) = $mails[0]{msg} =~ m{(https://login\.home\.test/reset/tokreset\d+x+)}; ok $link, 'an https link to this host in the body' or diag $mails[0]{msg};
    like $mails[0]{msg}, qr/works once, for 2 hours/, 'says how long';
    is $store->{audit}[-1], 'token.reset:1', 'audited';
    $tf->post_ok('/forgot' => form => { email => 'nobody@home.test' })->status_is(200)->text_like('.notice' => qr/If nobody\@home\.test has an account here/, 'an unknown address gets the same answer');
    is scalar @mails, 1, 'and no mail'; is scalar(keys %{ $store->{tokens} }), $before + 1, 'and no token';
    $tf->post_ok('/forgot' => form => { email => 'off@home.test' })->status_is(200); is scalar @mails, 1, 'a disabled account gets no mail either';
    $tf->post_ok('/forgot' => form => { email => 'garbage' })->status_is(200)->text_like('.notice' => qr/on its way/, 'garbage: same answer');
    $tf->post_ok('/forgot' => form => { email => 'fifth@home.test' })->status_is(200, 'the fifth ask still answers');
    $tf->post_ok('/forgot' => form => { email => 'ann@home.test' })->status_is(429)->text_like('.error' => qr/Too many requests from here/, 'the sixth ask in 15 minutes from one client is refused')->header_is('Retry-After' => 900);
    is scalar @mails, 1, 'and sends nothing';
    # the reset page
    my ($raw) = $link =~ m{/reset/(\S+)$};
    $tf->get_ok("/reset/$raw")->status_is(200)->text_like('h1' => qr/Set a new password/)->text_like('p' => qr/For ann\@home\.test\. When it is set, everything signed in to the account is signed out: every session, every personal API token, every connected app \(the phone apps too/)->element_exists('input[name=password]')->element_exists('input[name=password2]');
    $tf->get_ok('/reset/nonsense')->status_is(404)->text_like('h1' => qr/This link has expired/, 'a bad token: expired page');
    $tf->get_ok('/reset/' . ('a' x 40))->status_is(404, 'an unknown token: expired page');
    $tf->post_ok("/reset/$raw" => form => { password => 'short', password2 => 'short' })->status_is(400)->text_like('.error' => qr/at least 10 characters/);
    $tf->post_ok("/reset/$raw" => form => { password => 'a new password', password2 => 'another one' })->status_is(400)->text_like('.error' => qr/two copies differ/);
    ok Hearth::Identity::Password::verify('open sesame', $store->{accounts}{1}{hash}), 'password unchanged so far';
    $store->{sessions}{keepme} = { session_id => 'keepme', account_id => 1, expires_at => '2027-01-01 00:00:00+00' };
    $tf->post_ok("/reset/$raw" => form => { password => 'brand new one', password2 => 'brand new one' })->status_is(302)->header_is(Location => '/login');
    ok Hearth::Identity::Password::verify('brand new one', $store->{accounts}{1}{hash}), 'password set'; ok $store->{tokens}{$raw}{used}, 'token spent';
    ok !exists $store->{sessions}{keepme}, 'every session of the account ended';
    $tf->get_ok('/login')->status_is(200)->text_like('.notice' => qr/Password changed\. \d+ sessions? signed out\. Sign in with the new password\./, 'the sign-in form says what went');
    $tf->get_ok("/reset/$raw")->status_is(404, 'a spent link is gone');
    $tf->post_ok("/reset/$raw" => form => { password => 'brand new one', password2 => 'brand new one' })->status_is(404, 'and cannot be spent twice');
    $store->{accounts}{1}{hash} = Hearth::Identity::Password::hash('open sesame');
    # a mail that cannot go out: the same answer, the failure audited
    $store->{resets} = []; $refuse = 1;
    $tf->post_ok('/forgot' => form => { email => 'ann@home.test' })->status_is(200)->text_like('.notice' => qr/on its way/, 'the answer does not tell');
    is $store->{audit}[-1], 'mail.failed:reset', 'but the failure is audited'; $refuse = 0;
    # the admin: a reset link shown or mailed; an invitation makes an account without a password
    $tf->post_ok('/login' => form => { email => 'ann@home.test', password => 'open sesame' })->status_is(302);
    my %origin = (Origin => 'https://login.home.test', Host => 'login.home.test', 'X-Forwarded-Proto' => 'https');
    $tf->post_ok('/admin/accounts/link' => \%origin => form => { email => 'off@home.test', how => 'show' })->status_is(200)->text_like('.notice' => qr{Reset link for off\@home\.test, once, for 2 hours -- hand it over yourself: https://login\.home\.test/reset/tokreset\d+x+}, 'a link shown to hand over');
    @mails = ();
    $tf->post_ok('/admin/accounts/link' => \%origin => form => { email => 'off@home.test', how => 'mail' })->status_is(302)->header_is(Location => '/admin/accounts/show?email=off%40home.test', 'back to the account page');
    is scalar @mails, 1, 'mailed'; is $mails[0]{to}, 'off@home.test', 'to them';
    $tf->get_ok('/admin/accounts/show?email=off%40home.test')->status_is(200)->text_like('.notice' => qr/A reset link was mailed to off\@home\.test; it works once, for 2 hours\./);
    my ($rawoff) = $mails[0]{msg} =~ m{/reset/(tokreset\d+x+)};
    $tf->post_ok("/reset/$rawoff" => form => { password => 'something long', password2 => 'something long' })->status_is(410, 'a disabled account cannot set a password through its link');
    $tf->post_ok('/admin/accounts/link' => \%origin => form => { email => 'zed@home.test', how => 'show' })->status_is(400)->text_like('.error' => qr/No such account/);
    @mails = ();
    $tf->post_ok('/admin/accounts/invite' => \%origin => form => { email => 'New@home.test', name => 'Newcomer', admin => 1 })->status_is(302)->header_is(Location => '/admin/accounts/show?email=new%40home.test', 'to the newcomer\'s page');
    my $new = $store->find('new@home.test'); ok $new, 'account made'; ok !defined $new->{hash}, 'without a password'; is $new->{roles}, 'admin,user', 'with the admin role';
    is scalar @mails, 1, 'invitation mailed'; is $mails[0]{to}, 'new@home.test', 'to them'; like $mails[0]{msg}, qr/^Subject: Your account at home\.test\r$/m, 'subject'; like $mails[0]{msg}, qr/Hello Newcomer,/, 'by name'; like $mails[0]{msg}, qr/works once, for 7 days/, 'seven days';
    my ($rawnew) = $mails[0]{msg} =~ m{/reset/(tokinvite\d+x+)}; ok $rawnew, 'an invite token';
    is $store->{tokens}{$rawnew}{hours}, 168, 'for 7 days';
    # the welcome mail carries the phone app's connect link, and its QR as an inline attachment where Imager::QRCode is installed
    like $mails[0]{msg}, qr{^  https://account\.home\.test/app/connect\?u=new%40home\.test\r$}m, 'the connect link, on the account site, for the address invited'; like $mails[0]{msg}, qr/never in the app/, 'and what the app is';
    require Hearth::Login::Connect;
    if (Hearth::Login::Connect::qr_available()) {
        like $mails[0]{msg}, qr{^Content-Type: multipart/mixed; boundary="[^"]+"\r$}m, 'multipart: the QR attached';
        like $mails[0]{msg}, qr{^Content-Type: image/png; name="hearth-connect\.png"\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: inline; filename="hearth-connect\.png"\r\nContent-ID: <hearth-connect\@home\.test>\r$}m, 'the PNG inline with a Content-ID';
        like $mails[0]{msg}, qr/scan the QR code attached \(hearth-connect\.png\)/, 'named in the text'; like $mails[0]{msg}, qr/\r\niVBORw0KGgo/, 'a PNG, base64';
    }
    else { like $mails[0]{msg}, qr{^Content-Type: text/plain; charset=utf-8\r$}m, 'no Imager::QRCode here: plain text, the link alone' }
    $tf->get_ok('/admin/accounts/show?email=new%40home.test')->status_is(200)->text_like('.notice' => qr/new\@home\.test added with the admin role; an invitation was mailed, it works once, for 7 days\./)->content_like(qr/<dt>Password<\/dt><dd>none yet: an invitation link sets the first one<\/dd>/)->text_is('#link .panel__title' => 'Invitation link', 'no password yet: the link panel is an invitation');
    $tf->post_ok('/admin/accounts/invite' => \%origin => form => { email => 'new@home.test' })->status_is(400)->text_like('.error' => qr/exists already/);
    $tf->post_ok('/admin/accounts/invite' => \%origin => form => { email => 'nope' })->status_is(400)->text_like('.error' => qr/is not an email address/);
    $tf->post_ok('/admin/accounts/invite' => \%origin => form => { email => 'shown@home.test', how => 'show' })->status_is(200)->text_like('.notice' => qr{shown\@home\.test added\. Invitation link, once, for 7 days -- hand it over yourself: https://login\.home\.test/reset/tokinvite\d+x+});
    $refuse = 1;
    $tf->post_ok('/admin/accounts/invite' => \%origin => form => { email => 'nomail@home.test' })->status_is(400)->text_like('.error' => qr{nomail\@home\.test added, but the invitation could not be mailed \(connection refused\)\. Hand the link over yourself; it works once, for 7 days: https://login\.home\.test/reset/tokinvite});
    $refuse = 0;
    $tf->post_ok('/admin/accounts/link' => \%origin => form => { email => 'shown@home.test', how => 'show' })->status_is(200)->text_like('.notice' => qr/Invitation link for shown\@home\.test, once, for 7 days/, 'an account without a password gets an invitation link, not a reset');
    # the newcomer sets the password through the link and can sign in
    my $tn = Test::Mojo->new('Hearth::Login::App'); $tn->app->hearth($t->app->hearth); $tn->app->store($store); $tn->ua->max_redirects(0);
    $tn->get_ok("/reset/$rawnew")->status_is(200)->text_like('h1' => qr/Welcome, Newcomer/)->text_like('p' => qr/Set the password for new\@home\.test\./);
    $tn->post_ok("/reset/$rawnew" => form => { password => 'welcome aboard!', password2 => 'welcome aboard!' })->status_is(302)->header_is(Location => '/login');
    $tn->get_ok('/login')->status_is(200)->text_like('.notice' => qr/Your password is set\. Sign in with it\./);
    $tn->post_ok('/login' => form => { email => 'new@home.test', password => 'welcome aboard!' })->status_is(302, 'the newcomer signs in');
    $tf->get_ok('/admin/invite')->status_is(200)->element_exists('form[action=/admin/accounts/invite] input[name=email]', 'the invite form on the Invite page')->element_exists('form[action=/admin/accounts] input[name=password]', 'and the add form')->element_exists('nav.sidenav--page a.is-active[href="/admin/invite"]');
    $tf->get_ok('/admin/accounts/show?email=off%40home.test')->status_is(200)->element_exists('form[action=/admin/accounts/link] input[value=mail]', 'the mail-a-link button on the account page');
}

# ---- OAuth2 provider: Roundcube's way in (a code for a signed-in visitor, tokens bound to the session)
{
    require Digest::SHA;
    my $rc_secret = 'rc-s3cret';
    $store->{oauth_clients}{roundcube} = { client_id => 'roundcube', name => 'Roundcube', secret_hash => Digest::SHA::sha256_hex($rc_secret), redirect_uri => 'https://webmail.home.test/index.php/login/oauth' };
    my $tx = Test::Mojo->new('Hearth::Login::App');
    $tx->app->hearth({ base_domain => 'home.test', features => { login => { session_days => 7 } } });
    $tx->app->store($store);
    $tx->ua->max_redirects(0);
    my $auth = '/oauth/authorize?response_type=code&client_id=roundcube&redirect_uri=https%3A%2F%2Fwebmail.home.test%2Findex.php%2Flogin%2Foauth&scope=email&state=xyz';
    $tx->get_ok($auth)->status_is(302)->header_like(Location => qr{^/login\?next=%2Foauth%2Fauthorize%3F});
    $tx->get_ok('/oauth/authorize?response_type=code&client_id=nope&redirect_uri=x')->status_is(400)->content_like(qr/Unknown OAuth client/);
    $tx->get_ok('/oauth/authorize?response_type=code&client_id=roundcube&redirect_uri=https%3A%2F%2Fevil.example%2F')->status_is(400)->content_like(qr/not the one registered/);
    # signed in: a code at once, back to the client with the state
    $tx->post_ok('/login' => form => { email => 'ann@home.test', password => 'open sesame' })->status_is(302);
    my $osid = $tx->tx->res->cookie('hearth_session')->value;
    $tx->ua->on(start => sub ($ua, $t) { $t->req->headers->cookie("hearth_session=$osid") });
    $tx->get_ok($auth)->status_is(302);
    my $loc = Mojo::URL->new($tx->tx->res->headers->location);
    is $loc->host, 'webmail.home.test', 'back to the client'; is $loc->path, '/index.php/login/oauth', 'at its redirect URI';
    is $loc->query->param('state'), 'xyz', 'state echoed'; my $code = $loc->query->param('code'); like $code, qr/^[A-Za-z0-9]{48}$/, 'a code';
    $tx->get_ok('/oauth/authorize?response_type=token&client_id=roundcube&redirect_uri=https%3A%2F%2Fwebmail.home.test%2Findex.php%2Flogin%2Foauth')->status_is(302)->header_like(Location => qr/error=unsupported_response_type/);
    # the exchange (client authenticates with its secret in the body, as Roundcube does)
    my $tok = Test::Mojo->new('Hearth::Login::App'); $tok->app->hearth($tx->app->hearth); $tok->app->store($store); $tok->ua->max_redirects(0);
    $tok->post_ok('/oauth/token' => form => { grant_type => 'authorization_code', code => $code, redirect_uri => 'https://webmail.home.test/index.php/login/oauth', client_id => 'roundcube', client_secret => 'wrong' })->status_is(401)->json_is('/error' => 'invalid_client');
    ok $store->{oauth_codes}{$code}, 'a bad client secret did not spend the code';
    $tok->post_ok('/oauth/token' => form => { grant_type => 'authorization_code', code => $code, redirect_uri => 'https://webmail.home.test/other', client_id => 'roundcube', client_secret => $rc_secret })->status_is(400)->json_is('/error' => 'invalid_grant', 'redirect must match the code');
    ok !$store->{oauth_codes}{$code}, 'the code is spent on the attempt';
    $tx->get_ok($auth); $code = Mojo::URL->new($tx->tx->res->headers->location)->query->param('code');
    $tok->post_ok('/oauth/token' => form => { grant_type => 'authorization_code', code => $code, redirect_uri => 'https://webmail.home.test/index.php/login/oauth', client_id => 'roundcube', client_secret => $rc_secret })->status_is(200)->json_is('/token_type' => 'Bearer')->json_is('/expires_in' => 3600)->json_is('/scope' => 'email');
    my ($access, $refresh) = map { $tok->tx->res->json->{$_} } qw(access_token refresh_token);
    like $access, qr/^[A-Za-z0-9]{48}$/, 'access token'; like $refresh, qr/^[A-Za-z0-9]{48}$/, 'refresh token';
    is $store->{oauth_tokens}{$access}{session_id}, $osid, 'the token hangs off the session';
    $tok->post_ok('/oauth/token' => form => { grant_type => 'authorization_code', code => $code, redirect_uri => 'https://webmail.home.test/index.php/login/oauth', client_id => 'roundcube', client_secret => $rc_secret })->status_is(400)->json_is('/error' => 'invalid_grant', 'a code is good once');
    $tok->post_ok('/oauth/token' => form => { grant_type => 'password', client_id => 'roundcube', client_secret => $rc_secret })->status_is(400)->json_is('/error' => 'unsupported_grant_type');
    # who is it (Roundcube) and is it live (Dovecot)
    $tok->get_ok('/oauth/userinfo' => { Authorization => "Bearer $access" })->status_is(200)->json_is('/email' => 'ann@home.test')->json_is('/sub' => '1')->json_is('/name' => 'Ann')->header_is('Cache-Control' => 'no-store');
    $tok->get_ok('/oauth/userinfo' => { Authorization => 'Bearer nope' })->status_is(401)->header_is('WWW-Authenticate' => 'Bearer');
    $tok->get_ok('/oauth/userinfo' => { Authorization => "Bearer $refresh" })->status_is(401, 'a refresh token is not an access token');
    $tok->get_ok('/oauth/introspect' => { Authorization => "Bearer $access" })->status_is(200)->json_is('/active' => Mojo::JSON->true)->json_is('/username' => 'ann@home.test')->json_is('/client_id' => 'roundcube');
    $tok->post_ok('/oauth/introspect' => form => { token => $access })->status_is(200)->json_is('/active' => Mojo::JSON->true, 'RFC 7662 form too');
    $tok->get_ok('/oauth/introspect' => { Authorization => 'Bearer nope' })->status_is(200)->json_is('/active' => Mojo::JSON->false, 'an unknown token is simply not active');
    # refresh: a new pair, the old refresh token spent
    $tok->post_ok('/oauth/token' => form => { grant_type => 'refresh_token', refresh_token => $refresh, client_id => 'roundcube', client_secret => $rc_secret })->status_is(200);
    my $access2 = $tok->tx->res->json->{access_token}; isnt $access2, $access, 'a new access token';
    $tok->post_ok('/oauth/token' => form => { grant_type => 'refresh_token', refresh_token => $refresh, client_id => 'roundcube', client_secret => $rc_secret })->status_is(400)->json_is('/error' => 'invalid_grant', 'the old refresh token is spent');
    # logout once, everywhere: the session goes and Dovecot's next question gets "not active"
    $tx->get_ok('/logout')->status_is(302);
    $tok->get_ok('/oauth/introspect' => { Authorization => "Bearer $access2" })->status_is(200)->json_is('/active' => Mojo::JSON->false, 'token dead with the session');
    $tx->ua->unsubscribe('start');
}

# ---- limits (docs/login.md "Limits"): every account's mailbox and drive folder, use of limit, from the quota tables through the
# login's own handle (Hearth::Quotas with its SQL replaced; summary and over are the real code), an edit per row, the realm's
# defaults read-only above the list; a feature whose schema is not in the database shows nothing and says so
{
    package FakeQuotas;
    our @ISA = ('Hearth::Quotas');
    sub new ($class, %f) { bless { f => \%f }, $class }      # feature => { default_mb, quotas => { id => mb }, usages => { id => { bytes, items, age } } }; absent = no schema
    sub dbh { undef }
    sub table_ok    ($self, $f) { return $self->{f}{$f} ? 1 : 0 }
    sub usage_ok    ($self, $f) { return $self->{f}{$f} ? 1 : 0 }
    sub settings_ok ($self, $f) { return $self->{f}{$f} ? 1 : 0 }
    sub default_mb  ($self, $f) { return $self->{f}{$f}{default_mb} }
    sub quotas ($self, $f) { return { %{ $self->{f}{$f}{quotas} // {} } } }
    sub usages ($self, $f) { return { map { $_ => { %{ $self->{f}{$f}{usages}{$_} } } } keys %{ $self->{f}{$f}{usages} // {} } } }
    sub set_quota   ($self, $f, $id, $mb) { die "boom\n" if $self->{f}{$f}{broken}; $self->{f}{$f}{quotas}{$id} = $mb; 1 }
    sub clear_quota ($self, $f, $id) { return exists $self->{f}{$f}{quotas}{$id} ? do { delete $self->{f}{$f}{quotas}{$id}; 1 } : 0 }     # rows deleted, as DBI counts them (a 0 limit is a row too)
    # the accounts over a limit with their addresses (the real one joins identity.accounts; this one asks the store it was given)
    sub over_quota ($self, $f, $default_mb) { my $q = $self->quotas($f); my $u = $self->usages($f); my @o;
        for my $id (sort keys %$u) { my $limit = $self->limit_mb($q->{$id}, $default_mb); my $a = $self->{store}{accounts}{$id}; next unless $a && $a->{status} eq 'active' && Hearth::Quotas::over($limit, $u->{$id}{bytes}); push @o, { account_id => $id, email => lc $a->{email}, bytes => $u->{$id}{bytes}, items => $u->{$id}{items}, limit_mb => $limit } }
        return sort { $a->{email} cmp $b->{email} } @o }
}
{
    $store->{accounts}{1}{hash} = Hearth::Identity::Password::hash('open sesame');
    my $tq = Test::Mojo->new('Hearth::Login::App'); $tq->app->hearth($t->app->hearth); $tq->app->store($store); $tq->ua->max_redirects(0);
    $tq->post_ok('/login' => form => { email => 'ann@home.test', password => 'open sesame' })->status_is(302);
    my $bid = $store->create(email => q{quota@home.test}, display_name => q{Quota}, roles => [q{user}], secret_hash => Hearth::Identity::Password::hash(q{open sesame}));   # an account of this block's own: earlier blocks reshaped the store
    my $ann = '/admin/accounts/show?email=ann%40home.test'; my $qp = '/admin/accounts/show?email=quota%40home.test';
    my $words = sub { $tq->tx->res->dom->find('form.limit .limit__words')->map('text')->join("\n") };
    # no quota tables at all (the login's handle has no database here): the account page shows no limits block, nobody is over
    $tq->app->quotas(undef);
    $tq->get_ok($ann)->status_is(200)->element_exists_not('#limits', 'no tables: no limits block')->element_exists_not('form[action="/admin/accounts/limit"]', 'no edit forms');
    $tq->get_ok('/admin/accounts')->status_is(200)->text_is('#shortcuts a[href="/admin/accounts?status=over"] .badge' => '0', 'nobody over');
    # mail only: the default in the block's words, the account's row, the drive absent
    my $q = FakeQuotas->new(mail => { default_mb => 1048576, quotas => {}, usages => { 1 => { bytes => 3145728, items => 12, age => 60 } } }); $q->{store} = $store;
    $tq->app->quotas($q);
    $tq->get_ok($ann)->status_is(200)->element_exists('#limits form[action="/admin/accounts/limit"] input[name=feature][value=mail]', 'an edit form for the mailbox')->element_exists_not('#limits input[name=feature][value=drive]', 'none for the drive')
       ->text_like('#limits p' => qr/\(mailboxes: 1 TB\)/, 'the realm default, read-only')->element_exists_not('form.limit--over', 'not over');
    like $words->(), qr/^mailbox 3 MB of 1 TB$/, 'ann: use of the default';
    $tq->get_ok($qp)->status_is(200); like $words->(), qr/^mailbox nothing recorded$/, 'the new account: nothing recorded yet';
    # ann over her own limit: the words say so, and the Accounts page counts and lists her
    $q->{f}{mail}{quotas}{1} = 2;
    $tq->get_ok($ann)->status_is(200)->text_like('form.limit.limit--over .limit__words' => qr/^mailbox 3 MB of 2 MB -- OVER \(own limit\)$/, 'use, limit, OVER, her own limit');
    $tq->get_ok('/admin/accounts')->text_is('#shortcuts a[href="/admin/accounts?status=over"] .badge' => '1', 'one over');
    $tq->get_ok('/admin/accounts?status=over')->status_is(200)->text_like('#results .panel__title' => qr/over a limit/)->element_exists('#results a.addr[href="/admin/accounts/show?email=ann%40home.test"]', 'listed')->content_like(qr/mailbox 3 MB of 2 MB/, 'with the words');
    $tq->get_ok('/admin')->text_is('#accounts-summary .card__line--bad a' => '1 over a limit', 'the home card says so');
    # the default not recorded yet (no mail node applied since the migration): said plainly
    $q->{f}{mail}{default_mb} = undef;
    $tq->get_ok($ann)->status_is(200)->text_like('#limits p' => qr/\(mailboxes: not recorded yet\)/, 'no default recorded: said');
    like $words->(), qr/^mailbox 3 MB of 2 MB -- OVER \(own limit\)$/, 'her own limit holds without a default';
    $q->{f}{mail}{default_mb} = 1048576;
    # both features: the drive's row too
    $q->{f}{drive} = { default_mb => 10240, quotas => { $bid => 51200 }, usages => { 1 => { bytes => 1258291, items => 312, age => 5 }, $bid => { bytes => 0, items => 0, age => 5 } } };
    $tq->get_ok($ann)->status_is(200)->text_like('#limits p' => qr/\(drive folders: 10 GB\) \(mailboxes: 1 TB\)/, 'both defaults (the features in name order)');
    like $words->(), qr/^drive 1 MB of 10 GB$/m, 'ann\'s drive: use of the default';
    $tq->get_ok($qp)->status_is(200); my $w = $words->(); like $w, qr/^drive 0 B of 50 GB \(own limit\)$/m, 'the new account\'s drive: its own limit'; like $w, qr/^mailbox nothing recorded$/m, 'its mailbox still unrecorded';
    # set a limit: size words as everywhere else (Hearth::Util::parse_size), written through the quotas store, back to the page with a notice
    $tq->post_ok('/admin/accounts/limit' => \%origin => form => { email => 'quota@home.test', feature => 'mail', size => '5G' })->status_is(302)->header_is(Location => $qp);
    is $q->{f}{mail}{quotas}{$bid}, 5120, 'the row: 5 GB in MB';
    $tq->get_ok($qp)->text_like('.notice' => qr/^quota\@home\.test: mailbox limit 5 GB \(Dovecot reads it at the next sign-in or delivery\)\.$/);
    like $words->(), qr/^mailbox use not recorded of 5 GB \(own limit\)$/m, 'a limit without a use: the limit, the use unknown';
    $tq->post_ok('/admin/accounts/limit' => \%origin => form => { email => 'Quota@Home.test', feature => 'drive', size => ' 1.5T ' })->status_is(302);
    is $q->{f}{drive}{quotas}{$bid}, 1572864, 'the drive\'s row, the address case-insensitive, the size trimmed';
    $tq->get_ok($qp)->text_like('.notice' => qr/^quota\@home\.test: drive folder limit 1\.5 TB \(the drive reads it at once\)\.$/);
    $tq->post_ok('/admin/accounts/limit' => \%origin => form => { email => 'quota@home.test', feature => 'mail', size => '0' })->status_is(302);
    is $q->{f}{mail}{quotas}{$bid}, 0, '0 = unlimited'; $tq->get_ok($qp)->text_like('.notice' => qr/mailbox limit unlimited/);
    $tq->post_ok('/admin/accounts/limit' => \%origin => form => { email => 'quota@home.test', feature => 'mail', size => 'unlimited' })->status_is(302); is $q->{f}{mail}{quotas}{$bid}, 0, 'so is the word';
    # back to the default: the row goes
    $tq->post_ok('/admin/accounts/limit' => \%origin => form => { email => 'quota@home.test', feature => 'mail', size => 'default' })->status_is(302);
    ok !exists $q->{f}{mail}{quotas}{$bid}, 'the row is gone'; $tq->get_ok($qp)->text_like('.notice' => qr/^quota\@home\.test: mailbox limit back to the realm's default \(1 TB\)\.$/);
    $tq->post_ok('/admin/accounts/limit' => \%origin => form => { email => 'quota@home.test', feature => 'mail', size => 'Default' })->status_is(302, 'default again (any case): fine');
    # what is refused: the account page comes back with the error
    $tq->post_ok('/admin/accounts/limit' => \%origin => form => { email => 'quota@home.test', feature => 'mail', size => 'lots' })->status_is(400)->text_like('.error' => qr/A limit looks like 500M, 2G or 1T \(0 for unlimited, default for the realm's\); 'lots' is not one\./)->element_exists('#who', 'on the account page');
    $tq->post_ok('/admin/accounts/limit' => \%origin => form => { email => 'quota@home.test', feature => 'mail', size => '' })->status_is(400)->text_like('.error' => qr/'' is not one/);
    $tq->post_ok('/admin/accounts/limit' => \%origin => form => { email => 'quota@home.test', feature => 'notes', size => '1G' })->status_is(400)->text_like('.error' => qr/feature must be mail or drive\./);
    $tq->post_ok('/admin/accounts/limit' => \%origin => form => { email => 'quota@home.test', size => '1G' })->status_is(400)->text_like('.error' => qr/feature must be mail or drive\./, 'no feature at all');
    $tq->post_ok('/admin/accounts/limit' => \%origin => form => { email => 'nobody@home.test', feature => 'mail', size => '1G' })->status_is(400)->text_like('.error' => qr/No such account\./)->element_exists('#search', 'no account: the Accounts page says so');
    $tq->post_ok('/admin/accounts/limit' => \%origin => form => { email => 'ann@home.test', feature => 'mail', size => '9G' })->status_is(302, 'your own account is fine (a limit is not a lock-out)'); is $q->{f}{mail}{quotas}{1}, 9216;
    delete $q->{f}{drive};
    $tq->post_ok('/admin/accounts/limit' => \%origin => form => { email => 'quota@home.test', feature => 'drive', size => '1G' })->status_is(400)->text_like('.error' => qr/The drive feature's tables are not in this realm's database: nothing to set\./);
    $q->{f}{mail}{broken} = 1;
    $tq->post_ok('/admin/accounts/limit' => \%origin => form => { email => 'quota@home.test', feature => 'mail', size => '1G' })->status_is(400)->text_like('.error' => qr/^Could not set the limit: boom$/);
    delete $q->{f}{mail}{broken};
    $tq->post_ok('/admin/accounts/limit' => form => { email => 'quota@home.test', feature => 'mail', size => '1G' })->status_is(403, 'no Origin: refused like every admin POST');
    # a plain user: 403
    $store->create(email => 'plainq@home.test', display_name => 'Plain', roles => ['user'], secret_hash => Hearth::Identity::Password::hash('open sesame'));
    my $tp = Test::Mojo->new('Hearth::Login::App'); $tp->app->hearth($t->app->hearth); $tp->app->store($store); $tp->app->quotas($q); $tp->ua->max_redirects(0);
    $tp->post_ok('/login' => form => { email => 'plainq@home.test', password => 'open sesame' })->status_is(302);
    $tp->post_ok('/admin/accounts/limit' => \%origin => form => { email => 'quota@home.test', feature => 'mail', size => '1G' })->status_is(403);
    is $q->{f}{mail}{quotas}{$bid}, undef, 'and nothing was written';
    # the words the template uses
    is Hearth::Login::App::Controller::Main::limit_words(undef, 1048576), 'nothing recorded', 'no row';
    is Hearth::Login::App::Controller::Main::limit_words({ bytes => undef, limit_mb => 5120, over => 0 }, 1048576), 'use not recorded of 5 GB', 'a limit without a use';
    is Hearth::Login::App::Controller::Main::limit_words({ bytes => 13312, limit_mb => 0, over => 0 }, 0), '13 KB of unlimited', 'unlimited';
    delete $q->{f}{mail}{quotas}{1};
}

# ---- the admin shell (0.89.0, docs/login.md "The admin page"): one menu at the left on every page, the active item marked; the
# pages themselves; the requests store faked like the identity store -- and absent first, when every page still renders and says so
{
    $store->{accounts}{1}{hash} = Hearth::Identity::Password::hash('open sesame');
    my $ta = Test::Mojo->new('Hearth::Login::App'); $ta->app->hearth($t->app->hearth); $ta->app->store($store); $ta->ua->max_redirects(0);
    $ta->post_ok('/login' => form => { email => 'ann@home.test', password => 'open sesame' })->status_is(302);
    my %origin = (Origin => 'https://login.home.test', Host => 'login.home.test', 'X-Forwarded-Proto' => 'https');
    my $no_queue = qr/^The request queue is not set up on this realm yet \(it needs hearthd 0\.89\.0 on the nodes and the fleet feature with a database\)\.$/;
    $ta->app->requests(undef);
    my @pages = ('/admin' => 'Home', '/admin/fleet' => 'Fleet', '/admin/accounts' => 'Accounts', '/admin/invite' => 'Invite', '/admin/features' => 'Features', '/admin/limits' => 'Limits', '/admin/settings' => 'Settings', '/admin/activity' => 'Activity', '/admin/requests' => 'Requests');
    while (my ($path, $label) = splice @pages, 0, 2) {
        $ta->get_ok($path)->status_is(200)->element_exists('body.has-pane > input#pane-toggle.sidenav-toggle', "$path: the menu's toggle")->element_exists('nav.sidenav.sidenav--tree.sidenav--page[aria-label=Admin]', 'the menu')
           ->text_like('nav.sidenav--page a.sidenav__item.is-active' => qr/^$label\s*$/, "$path: $label is the active item")->element_exists(qq{nav.sidenav--page a.sidenav__item[href="$path"][aria-current=page]})
           ->element_exists('main .pane-bar label[for=pane-toggle]', 'the bar with the hamburger for a phone')->element_exists('nav.sidenav--page .sidenav__foot a[href="/account"]', 'Your account in the foot')->header_is('Cache-Control' => 'no-store');
    }
    is_deeply [ map { $_->text =~ s/\s+$//r } $ta->get_ok('/admin')->tx->res->dom->find('nav.sidenav--page a.sidenav__item')->each ], [qw(Home Fleet Accounts Invite Domains Features Limits Settings Activity Requests), 'Your account'], 'the items in order; no Features sub-items without an overview or facts';
    $ta->get_ok('/admin')->element_exists_not('nav.sidenav--page a[href="/admin/requests"] .badge', 'no count without a queue')->text_like('#requests-summary .card__line' => $no_queue, 'the home page\'s Requests card says what is missing');
    $ta->get_ok('/admin/requests')->status_is(200)->text_like('.banner--info' => $no_queue, 'so does the Requests page')->element_exists_not('#requests');
    $ta->get_ok('/admin/features/certificates')->status_is(200)->content_like(qr/No node has reported its certificates yet\. The request queue is not set up on this realm yet/, 'a feature page without facts or a queue: both said')->element_exists_not('form[action="/admin/requests"]', 'no Renew now button');
    $ta->get_ok('/admin/features/nope')->status_is(404);
    $ta->post_ok('/admin/requests' => \%origin => form => { kind => 'fleet.upgrade' })->status_is(400)->text_like('.error' => $no_queue, 'a POST without the queue says the same');
    # ---- suggest: from two characters, by address and name, ten at most, the JSON shape
    $ta->get_ok('/admin/accounts/suggest?q=a')->status_is(200)->json_is('' => [], 'one character: nothing')->header_is('Cache-Control' => 'no-store');
    $ta->get_ok('/admin/accounts/suggest?q=an')->status_is(200)->json_is('/0/email' => 'ann@home.test')->json_is('/0/display_name' => 'Ann')->json_is('/0/status' => 'active');
    $ta->get_ok('/admin/accounts/suggest?q=OF')->json_is('/0/email' => 'off@home.test')->json_is('/0/status' => 'disabled', 'by address, any case; the status comes along');
    $ta->get_ok('/admin/accounts/suggest?q=newcomer')->json_is('/0/email' => 'new@home.test', 'by name');
    $store->create(email => "zz$_\@home.test", display_name => "Zed $_", roles => ['user'], secret_hash => undef) for 1 .. 15;
    my $j = $ta->get_ok('/admin/accounts/suggest?q=zz')->tx->res->json; is scalar @$j, 10, 'ten at most'; is_deeply [ sort keys %{ $j->[0] } ], [qw(display_name email status)], 'the shape: email, display_name, status';
    # ---- the Accounts page: the box, the shortcuts with their counts, a list only when asked
    $ta->get_ok('/admin/accounts')->status_is(200)->element_exists('#search input[name=email][data-suggest="/admin/accounts/suggest"][data-suggest-key=email]', 'the box asks for suggestions')->element_exists('#search form[action="/admin/accounts/show"]', 'and opens the account')
       ->text_is('#shortcuts a[href="/admin/accounts?status=disabled"] .badge' => '1', 'one suspended')->text_is('#shortcuts a[href="/admin/accounts?status=archived"] .badge' => '0', 'none archived')->element_exists_not('#results', 'no list until asked')->content_unlike(qr/zz07\@home\.test/, 'no account listed');
    $ta->get_ok('/admin/accounts?q=zz1')->status_is(200)->text_like('#results .panel__title' => qr/matching 'zz1'/)->element_exists('#results a.addr[href="/admin/accounts/show?email=zz10%40home.test"]', 'a match links to its page');
    $ta->get_ok('/admin/accounts?status=disabled')->status_is(200)->element_exists('#results .item.disabled a.addr[href="/admin/accounts/show?email=off%40home.test"]')->text_like('#results .item.disabled small' => qr/suspended/, 'in words');
    $ta->get_ok('/admin/accounts/show?email=zz1')->status_is(302)->header_is(Location => '/admin/accounts?q=zz1', 'the box submitted with a part of a name: a search');
    $ta->get_ok('/admin/accounts/show')->status_is(302)->header_is(Location => '/admin/accounts');
    # ---- the account page: every action for an active account
    my $dave = $store->create(email => 'dave@home.test', display_name => 'Dave', roles => ['user'], secret_hash => Hearth::Identity::Password::hash('daves password'));
    my $page = '/admin/accounts/show?email=dave%40home.test';
    my $all = sub ($sel) { my $e = $ta->tx->res->dom->at($sel); $e ? $e->all_text =~ s/\s+/ /gr : '' };
    $ta->get_ok($page)->status_is(200)->text_like('h1' => qr/^dave\@home\.test/)->text_is('h1 small' => 'Dave')->text_is('#status' => 'Active')->content_like(qr/<dt>Roles<\/dt><dd>user<\/dd>/)->content_like(qr/<dt>Since<\/dt><dd>2026-12-07 00:00<\/dd>/)->content_like(qr/<dt>Last sign-in<\/dt><dd>none among the last 200 events of this account<\/dd>/)->content_like(qr/<dt>Sessions<\/dt><dd>0 open<\/dd>/)->content_like(qr/<dt>Password<\/dt><dd>set<\/dd>/)
       ->text_is('#suspend .panel__title' => 'Suspend')->element_exists('#suspend form[action="/admin/accounts/status"] input[name=status][value=disabled]')->element_exists('#suspend button.btn-danger[onclick]', 'a confirm on the button')
       ->element_exists('#password form[action="/admin/accounts/password"] input[name=password][minlength="10"]')->text_is('#link .panel__title' => 'Reset link')->element_exists('#link form[action="/admin/accounts/link"] input[name=how][value=mail]')->element_exists('#link form input[name=how][value=show]')
       ->text_is('#role .panel__title' => 'Admin role')->element_exists('#role form[action="/admin/accounts/role"] input[name=action][value=grant]')->text_is('#role button' => 'Make admin')
       ->text_is('#archive .panel__title' => 'Archive')->element_exists('#archive form[action="/admin/accounts/status"] input[name=status][value=archived]')->content_like(qr/locked out like a suspended one, everything kept/, 'archive explained')
       ->text_is('#delete .panel__title' => 'Delete')->element_exists('#delete form[action="/admin/accounts/delete"] input[name=confirm][required]', 'the typed confirmation')->element_exists('#delete input[name=email][value="dave@home.test"]')
       ->text_like('nav.sidenav--page a.sidenav__item.is-active' => qr/^Accounts/, 'Accounts stays the active item')->element_exists_not('#recent', 'nothing happened to him yet');
    # Suspend -> Unsuspend: the status word and its stamp
    $ta->post_ok('/admin/accounts/status' => \%origin => form => { email => 'dave@home.test', status => 'disabled' })->status_is(302)->header_is(Location => $page, 'back to the account page');
    is $store->{accounts}{$dave}{status}, 'disabled', 'suspended';
    $ta->get_ok($page)->status_is(200)->text_like('.notice' => qr/^dave\@home\.test is suspended: signed out everywhere; sign-in and mail are refused until unsuspended\.$/)->text_is('#status' => 'Suspended')->content_like(qr/Suspended<\/span> since 2026-12-23 09:15 -- signed out everywhere; sign-in and mail refused/)
       ->text_is('#suspend .panel__title' => 'Unsuspend')->element_exists('#suspend form input[name=status][value=active]')->element_exists('#archive', 'Archive still offered')->element_exists('#recent', 'the recent activity shows up')->content_like(qr/<td>suspended<\/td>/, 'in words');
    $ta->post_ok('/admin/accounts/status' => \%origin => form => { email => 'dave@home.test', status => 'active' })->status_is(302);
    $ta->get_ok($page)->text_like('.notice' => qr/is active again: they can sign in and get mail\./)->text_is('#status' => 'Active')->content_unlike(qr/Suspended since/);
    # Archive -> Restore
    $ta->post_ok('/admin/accounts/status' => \%origin => form => { email => 'dave@home.test', status => 'archived' })->status_is(302)->header_is(Location => $page);
    is $store->{accounts}{$dave}{status}, 'archived', 'archived'; is $store->{audit}[-1], "account.archived:$dave", 'audited as the store does';
    $ta->get_ok($page)->status_is(200)->text_like('.notice' => qr/is archived: locked out like a suspended account, everything kept, out of the lists\. Restore brings it back\./)->text_is('#status' => 'Archived')->content_like(qr/Archived<\/span> since 2026-12-23 09:15 -- locked out like a suspended account/)
       ->text_is('#archive .panel__title' => 'Restore')->element_exists('#archive form input[name=status][value=active]')->element_exists('#delete', 'Delete offered')
       ->element_exists_not('#suspend', 'an archived account is not suspended on top')->element_exists_not('#password')->element_exists_not('#link')->element_exists_not('#role')->element_exists_not('#limits', 'nothing to set on an archived account');
    $ta->get_ok('/admin/accounts?status=archived')->element_exists('#results a.addr[href="/admin/accounts/show?email=dave%40home.test"]', 'listed among the archived')->text_like('#results .item small' => qr/archived/);
    $ta->get_ok('/admin/accounts')->text_is('#shortcuts a[href="/admin/accounts?status=archived"] .badge' => '1', 'counted');
    $ta->get_ok('/admin/accounts/suggest?q=dav')->json_is('/0/status' => 'archived', 'still suggested, with its status');
    $ta->post_ok('/admin/accounts/status' => \%origin => form => { email => 'dave@home.test', status => 'active' })->status_is(302);
    $ta->get_ok($page)->text_like('.notice' => qr/is restored: active again, back in the lists\./)->text_is('#status' => 'Active'); ok !exists $store->{accounts}{$dave}{archived_at}, 'the stamp is cleared';
    # what is refused
    $ta->post_ok('/admin/accounts/status' => \%origin => form => { email => 'dave@home.test', status => 'deleted' })->status_is(400)->text_like('.error' => qr/status must be active, disabled or archived\./);
    $ta->post_ok('/admin/accounts/status' => \%origin => form => { email => 'ann@home.test', status => 'archived' })->status_is(400)->text_like('.error' => qr/You cannot archive your own account from here\./);
    $ta->get_ok('/admin/accounts/show?email=ann%40home.test')->status_is(200)->element_exists_not('#suspend')->element_exists_not('#archive')->element_exists_not('#delete')->element_exists_not('#role form', 'your own account: no lock-out, no revoke')->content_like(qr/You cannot suspend, archive or delete your own account/);
    # Delete: the address typed; without a requests store the identity rows go and the notice names the command (no overview,
    # no quota tables here: all three store features)
    $ta->post_ok('/admin/accounts/delete' => \%origin => form => { email => 'dave@home.test', confirm => 'dave' })->status_is(400)->text_like('.error' => qr/^Type the address dave\@home\.test to confirm the deletion\.$/);
    ok $store->{accounts}{$dave}, 'nothing happened';
    $ta->post_ok('/admin/accounts/delete' => \%origin => form => { email => 'ann@home.test', confirm => 'ann@home.test' })->status_is(400)->text_like('.error' => qr/You cannot delete your own account from here\./);
    $store->create_session(session_id => 'd' x 48, account_id => $dave, days => 7, client => 'x');
    $ta->post_ok('/admin/accounts/delete' => \%origin => form => { email => 'Dave@Home.test', confirm => ' DAVE@home.test ' })->status_is(302)->header_is(Location => '/admin/accounts', 'typed in any case, spaces trimmed');
    ok !$store->{accounts}{$dave}, 'the account row is gone (purge)'; ok !$store->{sessions}{'d' x 48}, 'his session is gone';
    is $store->{audit}[-1], "account.purged:$dave"; is $store->{audit}[-2], "account.deleted:$dave", 'deleted, then purged';
    $ta->get_ok('/admin/accounts')->status_is(200)->text_like('.notice' => qr/^dave\@home\.test is deleted: the account, its addresses, roles and sessions are gone now\. The mailbox, drive folder, calendars and contacts and webmail identities stay on the nodes \(the request queue is not set up on this realm yet\): run sudo hearth account deprovision dave\@home\.test --purge there\.$/);
    $ta->get_ok($page)->status_is(302)->header_is(Location => '/admin/accounts?q=dave%40home.test', 'its page is a search now');
    # ---- with a requests store: Delete queues one purge-account request per store feature, with email and account id
    my $rq = FakeRequests->new; $ta->app->requests($rq);
    my $erin = $store->create(email => 'erin@home.test', display_name => 'Erin', roles => ['user'], secret_hash => undef);
    $ta->post_ok('/admin/accounts/delete' => \%origin => form => { email => 'erin@home.test', confirm => 'erin@home.test' })->status_is(302);
    my @rows = $rq->list; is scalar @rows, 4, 'four requests'; is_deeply [ sort map { $_->{kind} } @rows ], [qw(calendar.purge-account drive.purge-account mail.purge-account webmail.purge-account)], 'one per store feature (no overview, no quota tables: all four, the Roundcube rows among them)';
    is_deeply $rows[0]{args}, { email => 'erin@home.test', account_id => $erin }, 'the address and the account id'; is $rows[0]{asked_by}, 'ann@home.test', 'asked by the admin'; ok !defined $rows[0]{target}, 'any node of the feature';
    ok !$store->{accounts}{$erin}, 'purged';
    $ta->get_ok('/admin/accounts')->text_like('.notice' => qr/^erin\@home\.test is deleted: the account, its addresses, roles and sessions are gone now\. The mailbox, drive folder, calendars and contacts and webmail identities are removed by the nodes within a minute: see Requests\.$/);
    $ta->get_ok('/admin')->text_is('nav.sidenav--page a[href="/admin/requests"] .badge' => '4', 'the menu counts the requests in flight')->content_like(qr/<strong>4<\/strong> in flight \(queued or running\)/);
    # ---- an overview and facts: the Features sub-items, the cards, the feature pages and their buttons
    my $dir = File::Temp::tempdir(CLEANUP => 1); my $file = "$dir/fleet-overview.json"; $ta->app->fleet_overview_file($file);
    my $T = JSON::PP::true; my $F = JSON::PP::false;
    my $u = sub ($u, $st = 'active') { { unit => $u, status => $st, tied => $T } };
    my $feat = sub (@n) { [ map { { name => $_, enabled => $T, problem => $F, units => [ $u->("$_.service") ], warnings => [] } } @n ] };
    Hearth::Fleet::Overview::write(Hearth::Fleet::Overview::build(now => time - 20, features => [qw(certificates backup mail fleet drive login)], from => { hostname => 'node-a', address => '198.51.100.1' }, answers => [
        { node => '198.51.100.1', pin => { name => 'node-a.home.test', hearthd => '0.88.5', last_contact => time - 20 }, status => { hearth => '0.88.5', hostname => 'node-a', ok => $T, warnings => [], features => $feat->(qw(certificates backup mail fleet drive login)) }, doctor => { healthy => $T, problems => [] } },
        { node => '198.51.100.2', pin => { name => 'node-b.home.test', hearthd => '0.89.0', last_contact => time - 20 }, status => { hearth => '0.89.0', hostname => 'node-b', ok => $T, warnings => [], features => $feat->(qw(certificates fleet login)) }, doctor => { healthy => $T, problems => [] } },
    ]), $file);
    $rq->set_facts(feature => 'certificates', node => 'node-a', facts => { manager => 'letsencrypt', orders => $T, certificates => [ { names => ['login.home.test', 'account.home.test'], issuer => "Let's Encrypt", not_after => time + 40 * 86400, days_left => 40, bundle => 'suite' } ],
                                                                        bundles => [ { name => 'suite', domains => ['home.test'], not_after => time + 40 * 86400, days_left => 40, ordered_by => 'node-a', ordered_at => time - 50 * 86400, installed_here => $T, current => $T } ] });
    $rq->set_facts(feature => 'certificates', node => 'node-b', facts => { manager => 'letsencrypt', orders => $T, certificates => [ { names => ['mail.home.test'], issuer => "Let's Encrypt", not_after => time + 5 * 86400, days_left => 5, bundle => undef } ],
                                                                        bundles => [ { name => 'suite', domains => ['home.test'], not_after => time + 40 * 86400, days_left => 40, ordered_by => 'node-a', ordered_at => time - 50 * 86400 - 10, installed_here => $T } ] });
    $rq->set_facts(feature => 'backup', node => 'node-a', facts => { repository => 'ssh://backups/./node-a', last => { at => time - 3600, archive => 'node-a-2026-12-23', ok => $T, bytes => 5 * 1048576 }, archives => 12, next => time + 80000 });
    $rq->set_facts(feature => 'backup', node => 'node-b', facts => { repository => 'ssh://backups/./node-b', last => undef, archives => 0 });
    $rq->set_facts(feature => 'mail', node => 'node-a', facts => { queue => 2, mailboxes => 40, usage_counted_at => time - 300, storage => 'shared', vip_holder => $T, dkim => [ { selector => 'h2026a', domain => 'home.test', state => 'signing', signing => $T, key => $T } ] });
    $rq->set_facts(feature => 'node', node => 'node-a', facts => { hearthd => '0.88.5', candidate => '0.89.0', hostname => 'node-a', uptime => 400000 });
    $rq->set_facts(feature => 'node', node => 'node-b', facts => { hearthd => '0.89.0', candidate => '0.89.0', hostname => 'node-b', uptime => 4000 });
    $rq->set_facts(feature => 'fleet', node => 'node-a', facts => { hearthd => '0.88.5', candidate => '0.89.0', master => $T, nodes => 2 });
    $ta->get_ok('/admin/features')->status_is(200);
    is_deeply [ map { $_->text =~ s/\s+$//r } $ta->tx->res->dom->find('nav.sidenav--page a.sidenav__item--sub')->each ], ['Certificates', 'Backups', 'Mail', 'Fleet upgrades'], 'the Features sub-items for the features the realm has';
    $ta->element_exists('#cards #feature-certificates a[href="/admin/features/certificates"]')->element_exists('#feature-drive')->element_exists_not('#feature-drive a', 'no page of its own');
    like $all->('#feature-certificates'), qr/2 nodes/; like $all->('#feature-certificates .card__counts'), qr/2 ok/; like $all->('#feature-certificates'), qr/soonest expiry: mail\.home\.test in 5 days/, 'the certificates headline';
    like $all->('#feature-backup'), qr/oldest last archive: node-b, never/, 'the backups headline'; like $all->('#feature-mail'), qr/queue: 2 messages, 40 mailboxes/, 'the mail headline';
    like $all->('#feature-fleet'), qr/2 versions of hearthd: 0\.89\.0 on 1, 0\.88\.5 on 1; 0\.89\.0 is in the repository/, 'the fleet headline';
    # Certificates: the bundles once (two nodes report them) with Renew now, then each node's installed certificates
    $ta->get_ok('/admin/features/certificates')->status_is(200)->text_like('nav.sidenav--page a.is-active' => qr/^Certificates/)->content_like(qr/<b>suite<\/b>/)->content_like(qr/home\.test<\/td>/)->content_like(qr/in 40 days/)->content_like(qr/node-a, \d{4}-\d\d-\d\d/)
       ->element_exists('#bundle-rows form[action="/admin/requests"] input[name=kind][value="certificates.renew"]')->element_exists('#bundle-rows form input[name=bundle][value=suite]')->element_exists('#bundle-rows form input[name=force][value="1"]')->element_exists('#bundle-rows form input[name=back][value="/admin/features/certificates"]')
       ->text_is('#bundle-rows form button' => 'Renew now')->element_exists('#bundle-rows form button[onclick]')->content_like(qr/login\.home\.test, account\.home\.test/)->content_like(qr/Let&#39;s Encrypt/)->content_like(qr/in 5 days/)->content_like(qr/<td>its own<\/td>/);
    is scalar(() = $ta->tx->res->body =~ /<b>suite<\/b>/g), 1, 'one row per bundle though two nodes report it';
    # POST /admin/requests: queued with the admin as asker, the allowed fields only, back to the page it came from
    $ta->post_ok('/admin/requests' => \%origin => form => { kind => 'certificates.renew', bundle => 'suite', force => 1, back => '/admin/features/certificates' })->status_is(302)->header_is(Location => '/admin/features/certificates');
    my ($r) = $rq->list(kind => 'certificates.renew'); is $r->{asked_by}, 'ann@home.test', 'asked by the admin'; is_deeply $r->{args}, { bundle => 'suite', force => JSON::PP::true }, 'the fields'; ok !defined $r->{target}, 'any node that orders bundles';
    $ta->get_ok('/admin/features/certificates')->text_like('.notice' => qr/^queued: renew the certificate bundle suite \(forced\); a node takes it within a minute\.$/);
    $ta->post_ok('/admin/requests' => \%origin => form => { kind => 'certificates.renew', bundle => 'suite', evil => 'x', back => 'https://evil.test/' })->status_is(302)->header_is(Location => '/admin/requests', 'a back that is not ours: the queue');
    ($r) = $rq->list(kind => 'certificates.renew'); ok !exists $r->{args}{evil}, 'an unknown field is dropped'; ok !exists $r->{args}{force}, 'force absent when not sent';
    $ta->post_ok('/admin/requests' => \%origin => form => { kind => 'mail.purge-account', email => 'x@home.test', account_id => 1 })->status_is(400)->text_like('.error' => qr/^Unknown request kind 'mail\.purge-account'\.$/, 'a kind no button queues is refused here (Delete queues it)');
    $ta->post_ok('/admin/requests' => \%origin => form => { kind => 'reboot.everything' })->status_is(400)->text_like('.error' => qr/Unknown request kind 'reboot\.everything'/);
    $ta->post_ok('/admin/requests' => \%origin => form => { kind => 'backup.run' })->status_is(400)->text_like('.error' => qr/Which node\? The form named none\./);
    $ta->post_ok('/admin/requests' => \%origin => form => { kind => 'backup.run', target => 'node-a', back => '/admin/features/backups' })->status_is(302)->header_is(Location => '/admin/features/backups');
    ($r) = $rq->list(kind => 'backup.run'); is $r->{target}, 'node-a', 'the node named'; is_deeply $r->{args}, {}, 'no args';
    $ta->get_ok('/admin/features/backups')->text_like('.notice' => qr/^queued: back up node-a now; a node takes it within a minute\.$/);
    $ta->post_ok('/admin/requests' => form => { kind => 'fleet.upgrade' })->status_is(403, 'no Origin: refused like every admin POST');
    # Backups: per node, Back up now naming the node
    $ta->get_ok('/admin/features/backups')->status_is(200)->text_like('nav.sidenav--page a.is-active' => qr/^Backups/)->content_like(qr/node-a-2026-12-23/)->content_like(qr/5 MB new in that run/)->content_like(qr/<td>12<\/td>/)->content_like(qr/>\s*never\s*</)
       ->element_exists('#backup-rows form input[name=kind][value="backup.run"]')->element_exists('#backup-rows form input[name=target][value="node-a"]')->element_exists('#backup-rows form input[name=target][value="node-b"]')->text_is('#backup-rows form button' => 'Back up now')->element_exists('#backup-rows form button[onclick]');
    # Mail: the queue, the mailboxes, the DKIM selectors
    $ta->get_ok('/admin/features/mail')->status_is(200)->text_like('nav.sidenav--page a.is-active' => qr/^Mail/)->content_like(qr/<dt>Queue<\/dt><dd>2 messages waiting to go out<\/dd>/)->content_like(qr/<dt>Mailboxes<\/dt><dd>40, use counted 5 min ago<\/dd>/)->content_like(qr/<dt>Mail store<\/dt><dd>shared<\/dd>/)
       ->content_like(qr/<td>h2026a<\/td><td>home\.test<\/td><td>signing<\/td><td>yes<\/td><td>present<\/td>/, 'a selector row')->content_like(qr/holds the mail address/);
    # Fleet upgrades: versions per node, the button when a candidate is newer
    $ta->get_ok('/admin/features/fleet')->status_is(200)->text_like('nav.sidenav--page a.is-active' => qr/^Fleet upgrades/)->element_exists('#upgrade form input[name=kind][value="fleet.upgrade"]')->text_is('#upgrade button' => 'Upgrade the fleet to 0.89.0')->element_exists('#upgrade button[onclick]')
       ->content_like(qr/1 node runs an older one/)->content_like(qr/run by a master \(node-a\)/)->content_like(qr/journalctl -t hearth/)->element_exists('#versions .pill--warn', 'node-a is behind')->content_like(qr/<td>up 4 d<\/td>/);
    $ta->post_ok('/admin/requests' => \%origin => form => { kind => 'fleet.upgrade', back => '/admin/features/fleet' })->status_is(302)->header_is(Location => '/admin/features/fleet');
    $ta->get_ok('/admin/features/fleet')->text_like('.notice' => qr/^queued: upgrade the fleet; a node takes it within a minute\.$/);
    $rq->set_facts(feature => 'node', node => 'node-a', facts => { hearthd => '0.89.0', candidate => '0.89.0', hostname => 'node-a', uptime => 400000 });
    $ta->get_ok('/admin/features/fleet')->element_exists_not('#upgrade', 'everyone on the candidate: no button')->content_like(qr/Every node runs hearthd 0\.89\.0, the newest the repository offers\./);
    # the overview's store features: Delete queues the ones the realm has (mail and drive here, no calendar)
    my $fay = $store->create(email => 'fay@home.test', display_name => 'Fay', roles => ['user'], secret_hash => undef);
    $ta->post_ok('/admin/accounts/delete' => \%origin => form => { email => 'fay@home.test', confirm => 'fay@home.test' })->status_is(302);
    is_deeply [ sort map { $_->{kind} } grep { ($_->{args}{email} // '') eq 'fay@home.test' } $rq->list ], [qw(drive.purge-account mail.purge-account)], 'the overview says which store features the realm has';
    $ta->get_ok('/admin/accounts')->text_like('.notice' => qr/The mailbox and drive folder are removed by the nodes within a minute: see Requests\./);
    # ---- Requests: the queue newest first, the fragment, Cancel for a queued one
    $ta->get_ok('/admin/requests')->status_is(200)->element_exists('#requests[data-src="/admin/requests?fragment=1"][data-every="15"]', 'repaints every 15 s')->content_like(qr/renew the certificate bundle suite \(forced\)/)->content_like(qr/back up node-a now/)->content_like(qr/upgrade the fleet/)
       ->content_like(qr/remove the mailbox of fay\@home\.test/)->content_like(qr/waiting for a node that does this/)->element_exists('#requests form[action="/admin/requests/cancel"] input[name=request_id]')->content_like(qr/<td>ann\@home\.test<\/td>/)->content_like(qr/account_id \d+, email fay\@home\.test/, 'the args summarized');
    my @asked = map { $_->text } $ta->tx->res->dom->find('#requests tbody td:nth-child(2)')->each; like $asked[0], qr/^remove the (mailbox|drive folder) of fay/, 'newest first';
    $ta->get_ok('/admin/requests?fragment=1')->status_is(200)->content_unlike(qr/<html/)->content_like(qr/^\s*<section class="panel" id="requests"/)->header_is('Cache-Control' => 'no-store');
    my ($up) = $rq->list(kind => 'fleet.upgrade'); my ($raw) = grep { $_->{request_id} == $up->{request_id} } @{ $rq->{rows} }; @$raw{qw(state node started_at ended_at result)} = ('done', 'node-a', time - 50, time - 20, "started as hearth-upgrade-x on node-a\neach node's line goes to the journal");
    $ta->get_ok('/admin/requests')->content_like(qr/<span class="state--done">done<\/span>/)->content_like(qr/<td>node-a<\/td>/)->content_like(qr/started as hearth-upgrade-x on node-a/)->element_exists_not(qq{#requests form input[name=request_id][value="$up->{request_id}"]}, 'no Cancel for a finished one');
    my ($bk) = $rq->list(kind => 'backup.run');
    $ta->post_ok('/admin/requests/cancel' => \%origin => form => { request_id => $bk->{request_id} })->status_is(302)->header_is(Location => '/admin/requests');
    is $rq->get($bk->{request_id})->{state}, 'cancelled', 'cancelled'; $ta->get_ok('/admin/requests')->text_like('.notice' => qr/^Request $bk->{request_id} is cancelled\.$/)->content_like(qr/<span class="state--cancelled">cancelled<\/span>/);
    $ta->post_ok('/admin/requests/cancel' => \%origin => form => { request_id => $bk->{request_id} })->status_is(302); $ta->get_ok('/admin/requests')->text_like('.notice' => qr/was not queued any more: nothing to cancel\./);
    $ta->post_ok('/admin/requests/cancel' => \%origin => form => { request_id => 'x' })->status_is(400)->text_like('.error' => qr/Which request\?/);
    # ---- Activity: the audit rows in words, newest first, one address or everyone, 50 / 500
    $ta->get_ok('/admin/activity')->status_is(200)->text_like('nav.sidenav--page a.is-active' => qr/^Activity/)->element_exists('form[action="/admin/activity"] input[name=email][data-suggest="/admin/accounts/suggest"]')->element_exists('select[name=last] option[value="50"][selected]');
    my @what = map { $_->text } $ta->tx->res->dom->find('#activity tbody td:nth-child(3)')->each;
    is $what[0], 'removed for good', 'newest first: the last purge'; ok((grep { $_ eq 'archived' } @what), 'archived in words'); ok((grep { $_ eq 'suspended' } @what), 'suspended'); ok((grep { $_ eq 'active again' } @what)); ok((grep { $_ eq 'signed in' } @what), 'signed in'); ok((grep { $_ eq 'role granted: admin' } @what), 'the role named'); ok((grep { /^address blocked shop\@ann\.home\.test via page$/ } @what), 'the address named');
    ok((grep { $_ eq 'sign-in failed' } @what), 'a failed sign-in, whose row has no account');
    my $signin = $ta->tx->res->dom->find('#activity tbody tr')->grep(sub { $_->at('td:nth-child(3)')->text eq 'signed in' && $_->at('td:nth-child(2) a') && $_->at('td:nth-child(2) a')->text eq 'ann@home.test' })->first; is $signin->at('td:nth-child(4)')->text, '127.0.0.1', 'the client address from the details'; is $signin->at('td:nth-child(2) a')->text, 'ann@home.test', 'who';
    $ta->get_ok('/admin/activity?email=ann%40home.test&last=5')->status_is(200)->text_like('#activity .panel__title' => qr/^ann\@home\.test/); is scalar @{ $ta->tx->res->dom->find('#activity tbody tr') }, 5, 'last=5';
    my $who = join("\n", map { $_->text } $ta->tx->res->dom->find('#activity tbody td:nth-child(2) a')->each); like $who, qr/^ann\@home\.test$/m; unlike $who, qr/off\@home\.test|dave\@home\.test/, 'her events alone';
    $ta->get_ok('/admin/activity?last=9999')->status_is(200)->element_exists('select[name=last] option[value="500"][selected]', 'capped at 500');
    # ---- the account page's bar and the Block/Unblock box with its suggestions
    $ta->get_ok('/account')->status_is(200)->element_exists('body.has-pane nav.sidenav--page[data-anchors][aria-label="Your account"]', 'the bar, over anchors')
       ->text_like('nav.sidenav--page a.sidenav__item[href="#addresses"]' => qr/^Your addresses/)->element_exists('nav.sidenav--page a.sidenav__item[href="#blocked"] .badge')->element_exists('nav.sidenav--page a[href="#domains"]')->text_is('nav.sidenav--page a[href="#block-one"]' => 'Block/Unblock an address')->element_exists('nav.sidenav--page a[href="#password"]')->element_exists('nav.sidenav--page a[href="#sessions"] .badge')
       ->element_exists_not('nav.sidenav--page a[href="#footer-link"]', 'no footer-link item without the mail table')->element_exists('nav.sidenav--page a[href="#addresses"].is-active', 'the first item marked')->element_exists_not('nav.sidenav--page .sidenav__foot', 'no foot on the account page')
       ->text_is('details#block-one summary h2' => 'Block/Unblock an address')->element_exists('details#block-one form#block-form[action="/account/block"] input[name=address][data-suggest="/account/suggest"][data-suggest-key=address]', 'one box with suggestions')
       ->element_exists('details#block-one form#block-form button[formaction="/account/unblock"]', 'the Unblock button posts to /account/unblock')->element_exists('section#password')->element_exists('section#sessions')->text_is('.topbar a[href="/admin"]' => 'Admin');
    # /account/suggest: her addresses, the blocked ones marked, ten at most
    $store->{aliases}{'shop@ann.home.test'} = { alias_id => 50, address => 'shop@ann.home.test', account_id => 1, enabled => 0, blocked_at => '2026-12-10 09:30:00+00', blocked_via => 'page' };
    $store->{aliases}{'shopping@ann.home.test'} = { alias_id => 51, address => 'shopping@ann.home.test', account_id => 1, enabled => 1 };
    $store->{aliases}{'other@home.test'} = { alias_id => 52, address => 'other@home.test', account_id => 2, enabled => 1 };
    $ta->get_ok('/account/suggest?q=s')->status_is(200)->json_is('' => [], 'one character: nothing');
    $ta->get_ok('/account/suggest?q=SHOP')->status_is(200)->json_is('/0/address' => 'shop@ann.home.test')->json_is('/0/blocked' => JSON::PP::true)->json_is('/1/address' => 'shopping@ann.home.test')->json_is('/1/blocked' => JSON::PP::false)->header_is('Cache-Control' => 'no-store');
    is scalar @{ $ta->tx->res->json }, 2, 'hers alone, not another account\'s'; is_deeply [ sort keys %{ $ta->tx->res->json->[0] } ], [qw(address blocked)], 'the shape: address, blocked';
    $store->{aliases}{"s$_\@ann.home.test"} = { alias_id => 100 + $_, address => "s$_\@ann.home.test", account_id => 1, enabled => 1 } for 1 .. 12;
    is scalar @{ $ta->get_ok('/account/suggest?q=ann.home')->tx->res->json }, 10, 'ten at most';
    $store->{aliases}{'hop@ann.home.test'} = { alias_id => 60, address => 'hop@ann.home.test', account_id => 1, enabled => 1 };
    is_deeply [ map { $_->{address} } @{ $ta->get_ok('/account/suggest?q=hop')->tx->res->json } ], [qw(hop@ann.home.test shop@ann.home.test shopping@ann.home.test)], 'the ones starting with the text first, then by name';
    delete $store->{aliases}{$_} for 'shop@ann.home.test', 'shopping@ann.home.test', 'other@home.test', 'hop@ann.home.test', map { "s$_\@ann.home.test" } 1 .. 12;
    $ta->app->fleet_overview_file(undef);
}

# ---- the account page's Recovery address and Tokens sections (identity 010), and the forgot flow mailing the recovery address
{
    my $tk = Test::Mojo->new('Hearth::Login::App'); $tk->app->hearth($t->app->hearth); $tk->app->store($store); $tk->ua->max_redirects(0);
    my @mails;
    $tk->app->mailer(Hearth::Mailer->new(from => 'noreply@home.test', transport => sub ($from, $to, $msg) { push @mails, { from => $from, to => $to, msg => $msg }; 1 }));
    $store->{accounts}{1}{hash} = Hearth::Identity::Password::hash('open sesame');
    $tk->post_ok('/login' => form => { email => 'ann@home.test', password => 'open sesame' })->status_is(302);
    my %origin = (Origin => 'https://login.home.test', Host => 'login.home.test', 'X-Forwarded-Proto' => 'https');
    $tk->get_ok('/account')->status_is(200)->element_exists('section#recovery form[action="/account/recovery"] input[name=recovery_email][value=""]', 'the recovery box, empty')
      ->content_like(qr/Tokens <small>\(0\)/, 'no tokens')->content_like(qr/None\. A token is made through the API itself/)->element_exists('nav a[href="#tokens"]')->element_exists('nav a[href="#recovery"]');
    # a new address needs the current password when the account has no second factor (security review 2026-12-30, #1)
    $tk->post_ok('/account/recovery' => \%origin => form => { recovery_email => 'ann.backup@elsewhere.test' })->status_is(400)->text_like('.error' => qr/^Changing the recovery address needs your current password\./, 'no password: refused');
    $tk->post_ok('/account/recovery' => \%origin => form => { recovery_email => 'ann.backup@elsewhere.test', current => 'not it at all' })->status_is(400)->text_like('.error' => qr/needs your current password/, 'a wrong one: refused');
    ok !defined $store->{accounts}{1}{recovery_email}, 'and nothing was saved';
    $tk->get_ok('/account')->element_exists('section#recovery input[name=current][type=password]', 'the box asks for it');
    $tk->post_ok('/account/recovery' => \%origin => form => { recovery_email => 'nonsense', current => 'open sesame' })->status_is(400)->text_like('.error' => qr/A recovery address looks like name\@domain\./);
    $tk->post_ok('/account/recovery' => \%origin => form => { recovery_email => 'Ann@home.test', current => 'open sesame' })->status_is(400)->text_like('.error' => qr/must be another address than the account's own\./);
    $tk->post_ok('/account/recovery' => \%origin => form => { recovery_email => ' Ann.Backup@elsewhere.test ', current => 'open sesame' })->status_is(302)->header_is(Location => '/account#recovery');
    is $store->{accounts}{1}{recovery_email}, 'ann.backup@elsewhere.test', 'saved, lowercased and trimmed';
    $tk->get_ok('/account')->content_like(qr/Recovery address saved/)->element_exists('input[name=recovery_email][value="ann.backup@elsewhere.test"]', 'shown in the box');
    # the forgot flow: an address set but not confirmed takes no link -- the mailbox here does (the review of 2026-12-31, S1:
    # a stolen session must not point the link elsewhere); confirmed but not 7 days old, the same; settled, the recovery address
    $store->{resets} = []; @mails = ();
    $tk->post_ok('/forgot' => { Host => 'login.home.test', 'X-Forwarded-Proto' => 'https' } => form => { email => 'ann@home.test' })->status_is(200)->text_like('.notice' => qr/If ann\@home\.test has an account here/, 'the answer gives nothing away');
    is scalar @mails, 1, 'one mail'; is $mails[0]{to}, 'ann@home.test', 'not confirmed: to the mailbox here';
    $store->{accounts}{1}{recovery_confirmed_at} = '2026-12-31 10:00:00+00'; @mails = ();
    $tk->post_ok('/forgot' => { Host => 'login.home.test', 'X-Forwarded-Proto' => 'https' } => form => { email => 'ann@home.test' })->status_is(200)->text_like('.notice' => qr/If ann\@home\.test has an account here/, 'the same answer');
    is $mails[0]{to}, 'ann@home.test', 'confirmed just now (no second factor): still the mailbox here';
    $store->{accounts}{1}{recovery_settled} = 1; @mails = ();
    $tk->post_ok('/forgot' => { Host => 'login.home.test', 'X-Forwarded-Proto' => 'https' } => form => { email => 'ann@home.test' })->status_is(200)->text_like('.notice' => qr/If ann\@home\.test has an account here/, 'the same answer');
    is scalar @mails, 1, 'one mail'; is $mails[0]{to}, 'ann.backup@elsewhere.test', 'confirmed 7 days ago: to the recovery address';
    like $mails[0]{msg}, qr/reset the password of ann\@home\.test/, 'names the account'; like $mails[0]{msg}, qr/because this address is the recovery address of ann\@home\.test/, 'and says why it came there';
    # cleared: back to the mailbox
    $tk->post_ok('/account/recovery' => \%origin => form => { recovery_email => '' })->status_is(302);
    ok !defined $store->{accounts}{1}{recovery_email}, 'cleared'; is $store->{audit}[-1], 'recovery.cleared', 'audited';
    @mails = ();
    $tk->post_ok('/forgot' => form => { email => 'ann@home.test' })->status_is(200); is $mails[0]{to}, 'ann@home.test', 'to the mailbox again'; unlike $mails[0]{msg}, qr/recovery address/, 'and no recovery line';
    $tk->get_ok('/account')->content_like(qr/Recovery address cleared/);
    # tokens: listed with name, scope in words, the dates; revoked by handle; an unknown handle (another account's) is a notice
    $store->{ptokens}{a} = { id => 'abcdef012345', name => 'laptop script', scope => 'write', account_id => 1, created_at => '2026-12-24 10:00:00+00', last_used_at => undef, expires_at => '2027-12-24 10:00:00+00' };
    $store->{ptokens}{b} = { id => '0123456789ab', name => 'phone', scope => 'read', account_id => 1, created_at => '2026-12-23 10:00:00+00', last_used_at => '2026-12-24 11:30:00+00', expires_at => '2027-01-23 10:00:00+00' };
    $store->{ptokens}{c} = { id => 'cccccccccccc', name => 'not hers', scope => 'admin', account_id => 2, created_at => '2026-12-23 10:00:00+00', last_used_at => undef, expires_at => '2027-01-23 10:00:00+00' };
    $tk->get_ok('/account')->status_is(200)->content_like(qr/Tokens <small>\(2\)/)
      ->content_like(qr{<span class="addr">laptop script</span><small>may read and write .{1,3} made 2026-12-24 .{1,3} last used never .{1,3} until 2027-12-24</small>})
      ->content_like(qr{<span class="addr">phone</span><small>may read .{1,3} made 2026-12-23 .{1,3} last used 2026-12-24 11:30 .{1,3} until 2027-01-23</small>})
      ->element_exists('form[action="/account/tokens/revoke"] input[name=id][value=abcdef012345]')->content_unlike(qr/not hers/, 'another account\'s token is not listed');
    $tk->post_ok('/account/tokens/revoke' => \%origin => form => { id => 'cccccccccccc' })->status_is(302); ok $store->{ptokens}{c}, 'another account\'s token cannot be revoked from here';
    $tk->get_ok('/account')->content_like(qr/No such token of yours: nothing to do/);
    $tk->post_ok('/account/tokens/revoke' => \%origin => form => { id => 'abcdef012345' })->status_is(302); ok !$store->{ptokens}{a}, 'revoked'; is $store->{audit}[-1], 'token.revoked:abcdef012345', 'audited';
    $tk->get_ok('/account')->content_like(qr/The token is revoked: whatever held it is out of the API now/)->content_like(qr/Tokens <small>\(1\)/);
    # a session the API made is named as such in the list, with its user agent
    my $asid = 'api' . ('p' x 45);
    $store->{sessions}{$asid} = { session_id => $asid, account_id => 1, client => '198.51.100.7', via => 'api', user_agent => 'curl/8.5.0', expires_at => '2027-01-01 00:00:00+00', created_at => 'now', last_seen_at => 'now' };
    $tk->get_ok('/account')->content_like(qr{another \(through the API\) .{1,3} from 198\.51\.100\.7 .{1,3} curl/8\.5\.0 .{1,3} last seen});
    delete $store->{sessions}{$asid}; delete $store->{ptokens};
}

# ---- the second factor (docs/login.md "The second factor"): the Security block, the step-up form, the admin page's gate
{
    my $t2 = Test::Mojo->new('Hearth::Login::App'); $t2->app->hearth($t->app->hearth); $t2->app->store($store); $t2->ua->max_redirects(0); $watch->($t2->app);
    local $t2->app->hearth->{features}{login}{admin_second_factor} = JSON::PP::true;     # on, as it is by default
    ok $t2->app->admin_second_factor, 'the switch reads on';
    $store->{accounts}{$_}{hash} = Hearth::Identity::Password::hash('open sesame') for grep { $store->{accounts}{$_}{email} =~ /^(ann|bob)@/ } keys %{ $store->{accounts} }; delete $store->{factors}; $store->{sf_fails} = {};
    $t2->post_ok('/login' => form => { email => 'ann@home.test', password => 'open sesame' })->status_is(302); my $sid = $t2->tx->res->cookie('hearth_session')->value;
    $store->{accounts}{77} = { account_id => 77, email => 'dan@home.test', display_name => 'Dan', status => 'active', roles => 'user', hash => Hearth::Identity::Password::hash('open sesame'), created_at => '2026-12-01 09:00:00+00' };   # a plain user
    my $tb = Test::Mojo->new('Hearth::Login::App'); $tb->app->hearth($t->app->hearth); $tb->app->store($store); $tb->ua->max_redirects(0);
    $tb->post_ok('/login' => form => { email => 'dan@home.test', password => 'open sesame' })->status_is(302);
    # ann (admin) without a factor: the admin page sends her to enrol, with a sentence why; so does the code form
    $t2->get_ok('/admin')->status_is(302)->header_is(Location => '/account#security', 'no factor: to the Security block');
    $t2->get_ok('/account')->status_is(200)->text_like('.notice' => qr/^The admin page needs a second factor: set up an authenticator app \(or the code by mail\) here first\.$/)
      ->element_exists('nav.sidenav--page a[href="#security"]', 'Security in the bar')->element_exists('#security form[action="/account/second-factor/totp"] button', 'the set-up button')
      ->content_like(qr/As an administrator you need one: the admin page and the API(?:&#39;|')s admin abilities ask for a six-digit code/, 'and why');
    $t2->get_ok('/second-factor')->status_is(302)->header_is(Location => '/account#security', 'the code form without a factor: enrol first');
    $t2->get_ok('/admin/fleet.json')->status_is(302, 'every admin path is gated');
    # enrol: the page shows the key, the otpauth link, the ten recovery codes -- once -- and the confirm box
    $t2->post_ok('/account/second-factor/totp' => \%origin)->status_is(200)->text_like('.notice' => qr/Scan the code with your authenticator app/)
      ->element_exists('#security code.key')->element_exists('#security pre.codes')->element_exists('#security form[action="/account/second-factor/confirm"] input[name=code][autocomplete=one-time-code]')
      ->element_exists('#security a[href^="otpauth://totp/home.test:ann@home.test?secret="]', 'the otpauth link names the realm and the account');
    my $f = $store->{factors}{1}; ok $f && !defined $f->{confirmed_at}, 'a pending enrolment in the store';
    is scalar(keys %{ $f->{codes} }), 10, 'ten recovery codes'; my ($key_shown) = $t2->tx->res->dom->at('#security code.key')->text =~ /^([A-Z2-7 ]+)$/; is(($key_shown // '') =~ s/ //gr, $f->{secret}, 'the key shown in groups is the one enrolled');
    my @codes_shown = split /\n/, $t2->tx->res->dom->at('#security pre.codes')->text; is scalar @codes_shown, 10; ok((grep { exists $f->{codes}{ Hearth::Identity::TOTP::normalize_recovery($_) } } @codes_shown) == 10, 'the codes shown are the ones kept');
    $t2->get_ok('/account')->status_is(200)->element_exists('#security code.key', 'the key is shown again while pending')->element_exists_not('#security pre.codes', 'the recovery codes are not');
    $t2->get_ok('/admin')->status_is(302)->header_is(Location => '/account#security', 'a pending enrolment counts for nothing yet');
    # confirm: a wrong code is refused (and counted), the right one enrols
    $t2->post_ok('/account/second-factor/confirm' => \%origin => form => { code => '000000' })->status_is(400)->text_like('.error' => qr/^That code is not right\./);
    is $store->{audit}[-1], 'second_factor.failed:1', 'the wrong code is an audit row'; like $warned[-1], qr/^second-factor code wrong for ann\@home\.test from 127\.0\.0\.1$/, 'and a journal line';
    my $code = Hearth::Identity::TOTP::code($f->{secret});
    $t2->post_ok('/account/second-factor/confirm' => \%origin => form => { code => "$code" })->status_is(302)->header_is(Location => '/account#security');
    ok defined $store->{factors}{1}{confirmed_at}, 'confirmed'; is $store->{audit}[-1], 'second_factor.enrolled:1';
    $t2->get_ok('/account')->status_is(200)->text_like('.notice' => qr/^Your authenticator app is enrolled\. The admin page asks for a code from it once an hour\.$/)
      ->content_like(qr/Second factor: an authenticator app\./)->content_like(qr/Enrolled since 2026-12-24 09:00/)->content_like(qr/10 recovery codes left/)->element_exists('#security form[action="/account/second-factor/off"] input[name=code]')->element_exists_not('#security code.key');
    # the gate: her session has not proved it -> the code form, and back to where she was going
    $t2->get_ok('/admin/accounts?q=bob')->status_is(302)->header_is(Location => '/second-factor?next=%2Fadmin%2Faccounts%3Fq%3Dbob', 'a stale session goes to the code form, with where it was going');
    $t2->get_ok('/second-factor?next=/admin/accounts?q=bob')->status_is(200)->text_like('h1' => qr/^Confirm it is you$/)->element_exists('form[action="/second-factor"] input[name=code][autocomplete=one-time-code]')
      ->element_exists('input[name=next][value="/admin/accounts?q=bob"]');
    $store->{sf_fails} = {};
    $t2->post_ok('/second-factor' => \%origin => form => { code => '123456', next => '/admin/accounts?q=bob' })->status_is(401)->text_like('.error' => qr/^That code is not right\./);
    is $store->{audit}[-1], 'second_factor.failed:1';
    $t2->post_ok('/second-factor' => \%origin => form => { code => "$code", next => '/admin' })->status_is(401, 'the code that confirmed the enrolment is spent: a code is accepted once');
    push @{ $store->{sf_fails}{1} }, '127.0.0.1' for 1 .. 3;      # five wrong codes in all
    $t2->post_ok('/second-factor' => \%origin => form => { code => "$code", next => '/admin' })->status_is(429)->header_is('Retry-After' => 600)->text_like('.error' => qr/^Too many wrong codes\. Wait ten minutes/);
    like $warned[-1], qr/^second-factor code refused for ann\@home\.test from 127\.0\.0\.1: too many wrong codes$/, 'the throttle writes its line';
    $store->{sf_fails} = {};
    # a recovery code works in place of the app, once; the step-up is audited and the page it was going to opens
    my ($rc) = @codes_shown;
    $t2->post_ok('/second-factor' => \%origin => form => { code => lc($rc) . ' ', next => '/admin/accounts?q=bob' })->status_is(302)->header_is(Location => '/admin/accounts?q=bob', 'a recovery code, case and spaces ignored');
    is $store->{audit}[-1], 'admin.step_up:1:recovery:0', 'the step-up audited with the method; no token for the page';
    ok $store->{sessions}{$sid}{second_factor_epoch} > time - 5, 'the session proved it now';
    $t2->get_ok('/admin/accounts?q=bob')->status_is(200, 'and the admin page opens');
    $t2->get_ok('/admin')->status_is(200)->text_like('h1' => qr/^Admin$/);
    $t2->get_ok('/account')->content_like(qr/9 recovery codes left/)->content_like(qr/<h3>Last step-ups<\/h3>\s*<ul class="sessions">\s*<li>2026-12-23 \d\d:\d\d .{1,3} on the admin page with a recovery code .{1,3} from 127\.0\.0\.1<\/li>/, 'the Security block lists the step-up');
    $t2->get_ok('/admin/accounts/show?email=ann%40home.test')->status_is(200)->content_like(qr/<dt>Second factor<\/dt><dd>authenticator app since 2026-12-24 09:00, last used 2026-12-24 09:01/, 'the admin page says who has what enrolled');
    # the same code twice, and a spent recovery code: refused; an hour later the gate asks again
    $store->{sessions}{$sid}{second_factor_epoch} = time - 3601;
    $t2->get_ok('/admin')->status_is(302)->header_is(Location => '/second-factor?next=%2Fadmin', 'an hour on: asked again');
    $t2->post_ok('/second-factor' => \%origin => form => { code => $rc, next => '/admin' })->status_is(401, 'a spent recovery code is refused');
    my $code2 = Hearth::Identity::TOTP::code($store->{factors}{1}{secret}, time + 30);     # the next step's code (one step of drift is taken), so it differs from the spent one: never the same step twice
    $store->{factors}{1}{last_step} = undef;
    $t2->post_ok('/second-factor' => \%origin => form => { code => $code2, next => 'https://elsewhere.example/' })->status_is(302)->header_is(Location => '/admin', 'a next that is not under /admin: the admin home');
    is $store->{audit}[-1], 'admin.step_up:1:totp:0';
    $t2->post_ok('/second-factor' => \%origin => form => { code => $code2, next => '/admin' })->status_is(401, 'the same code again: refused');
    # a plain user: the admin page is still 403 (the role comes first), the code form sends him to enrol
    $tb->get_ok('/admin')->status_is(403); $tb->get_ok('/second-factor')->status_is(302)->header_is(Location => '/account#security');
    # the Tokens block says what the migration did to a personal token of scope admin
    $store->_event(1, 'token.revoked', { id => 'abcdef012345', name => 'ops', reason => 'admin abilities run on the one-hour admin token now' });
    $t2->get_ok('/account')->content_like(qr/your personal token (?:&quot;|")ops(?:&quot;|") of scope admin was revoked by the upgrade: admin abilities run on the one-hour admin token now\./, 'the Tokens block says so');
    # turn it off: a wrong code, then the right one; the gate asks to enrol again
    $store->{sf_fails} = {};
    $t2->post_ok('/account/second-factor/off' => \%origin => form => { code => '999999' })->status_is(400)->text_like('.error' => qr/^That code is not right/);
    my ($rc2) = grep { !$store->{factors}{1}{codes}{ Hearth::Identity::TOTP::normalize_recovery($_) } } @codes_shown;
    $t2->post_ok('/account/second-factor/off' => \%origin => form => { code => $rc2 })->status_is(302)->header_is(Location => '/account#security');
    ok !$store->{factors}{1}, 'gone'; is $store->{audit}[-1], 'second_factor.removed:totp:1';
    $t2->get_ok('/account')->text_like('.notice' => qr/^The authenticator app is turned off and its recovery codes are void\. Set one up again before using the admin page\.$/);
    $t2->get_ok('/admin')->status_is(302)->header_is(Location => '/account#security', 'no factor again: enrol');
    $t2->post_ok('/account/second-factor/off' => \%origin => form => { code => 'x' })->status_is(400)->text_like('.error' => qr/^No authenticator app is enrolled\.$/);
    # the switch off: an administrator without a factor uses the admin page, and the Security block says a plain thing
    $t2->app->hearth->{features}{login}{admin_second_factor} = JSON::PP::false; delete $t2->app->{admin_second_factor};
    ok !$t2->app->admin_second_factor, 'the switch reads off';
    $t2->get_ok('/admin')->status_is(200, 'the admin page runs on the password alone');
    $t2->get_ok('/account')->content_like(qr/Second factor: none\. An authenticator app on your phone, or a code mailed to your recovery address, adds a second step/, 'and the Security block says a plain thing');
}
# Hearth::Login's check reads the switch
{
    my $login_cfg = sub ($fcfg) { return Hearth::Login->new(cli => $cli, name => 'login', config => $cfg, fcfg => { enabled => 1, %$fcfg }, runner => $runner, http => $http) };
    like join("\n", @{ $login_cfg->({ admin_second_factor => 'maybe' })->check->{problems} }), qr/admin_second_factor must be true or false \(got 'maybe'\)/, 'check: the switch takes true or false';
    like join("\n", @{ $login_cfg->({ admin_second_factor => 'false' })->check->{notes} }), qr/the second factor is switched off for administrators/, 'check notes a realm that switched it off';
    like join("\n", @{ $login_cfg->({ second_factor_grace_days => 'soon' })->check->{problems} }), qr/second_factor_grace_days must be a whole number/, 'check: the grace is a number of days';
    like join("\n", @{ $login_cfg->({ second_factor_grace_days => 0 })->check->{notes} }), qr/no grace for a second factor \(features\.login\.second_factor_grace_days: 0\)/, 'check notes a realm with no grace';
    is scalar(grep { /grace/ } @{ $login_cfg->({ second_factor_grace_days => 7 })->check->{notes} }), 0, 'seven days: nothing to note';
    unlike join("\n", @{ $login_cfg->({ admin_second_factor => 'true' })->check->{notes} }, @{ $login_cfg->({})->check->{notes} }), qr/switched off/, 'on, or unsaid: nothing';
}

# ---- the API section of the account page (docs/login.md "The API"): the bar's API item when the realm runs the api
# feature; /account/api lists the abilities the account may use from Hearth::API::Abilities -- the admin group only for
# an administrator, marked as needing the one-hour admin token -- with the install block for hearth-cli from the realm's
# apt source, a token from a shell, and the Claude Code skill
{
    $ENV{HEARTH_APT_DIR} = "$d/apt"; $ENV{HEARTH_APT_LISTS} = "$d/lists"; mkdir "$d/apt"; mkdir "$d/lists";    # never this machine's apt sources
    my $tk = Test::Mojo->new('Hearth::Login::App'); $tk->app->hearth($t->app->hearth); $tk->app->store($store); $tk->ua->max_redirects(0);
    $tk->get_ok('/account/api')->status_is(302)->header_is(Location => '/login?next=%2Faccount%2Fapi', 'signed out: to the form, and back here after');
    $tk->post_ok('/login' => form => { email => 'ann@home.test', password => 'open sesame' })->status_is(302);
    # no api feature anywhere (no overview either): no item in the bar; the page still answers and says so
    $tk->get_ok('/account')->status_is(200)->element_exists_not('a.sidenav__item[href="/account/api"]', 'no API item: the realm does not run the api feature');
    $tk->get_ok('/account/api')->status_is(200)->text_like('h1' => qr/The API/)->content_like(qr/This realm does not run the API yet: nothing answers at api\.home\.test/, 'the page says the API is not there yet');
    {
        local $t->app->hearth->{features}{api} = { enabled => JSON::PP::true, apt_source => 'deb [signed-by=/etc/apt/keyrings/suite.asc] https://apt.home.test/apt unstable main', apt_key_url => 'https://apt.home.test/apt/suite.asc' };
        $tk->get_ok('/account')->status_is(200)->text_is('a.sidenav__item[href="/account/api"]' => 'API', 'the bar gains API once the feature runs here')
          ->element_exists('a.sidenav__item.is-active[href="#addresses"]', 'the first block stays the marked one on the account page')->element_exists('#tokens a[href="/account/api"]', 'the Tokens block points at it');
        # ann is an administrator: every group, the admin one marked
        $tk->get_ok('/account/api')->status_is(200)->text_like(q{h1} => qr/The API/)->text_is(q{h1 small} => q{api.home.test})->content_unlike(qr/does not run the API yet/)
          ->element_exists('a.sidenav__item.is-active[href="/account/api"]', 'the API item is the marked one here')->element_exists('a.sidenav__item[href="/account#addresses"]', 'the other items lead back to the account page\'s blocks')
          ->element_exists('#api-auth')->element_exists('#api-account')->element_exists('#api-blocks')->element_exists('#api-admin', 'the admin group')
          ->text_is('#api-admin .pill' => 'needs the one-hour admin token', 'marked as needing the one-hour admin token')->content_like(qr{POST https://api\.home\.test/api/v1/auth/admin-token}, 'and how to get it')
          ->element_exists('details#api-sign-in')->element_exists('details#api-block-address')->element_exists('details#api-fleet', 'one row per ability')
          ->content_like(qr{<code>POST /api/v1/blocks</code>}, 'method and path')->content_like(qr{<code>DELETE /api/v1/blocks/\{address\}</code>}, 'a placeholder in braces')
          ->content_like(qr{<td><code>address</code></td>}, 'the parameters table, rendered')->content_like(qr{curl -s -X POST &#39;https://api\.home\.test/api/v1/blocks&#39;}, 'a cURL example')
          ->content_like(qr/Bearer \$ADMIN_TOKEN/, 'the admin examples hold the admin token')
          ->content_like(qr{<pre><code>sudo install -d /etc/apt/keyrings\ncurl -fsSL &#39;https://apt\.home\.test/apt/suite\.asc&#39; \| sudo tee /etc/apt/keyrings/suite\.asc &gt;/dev/null\necho &#39;deb \[signed-by=/etc/apt/keyrings/suite\.asc\] https://apt\.home\.test/apt unstable main&#39; \| sudo tee /etc/apt/sources\.list\.d/hearth\.list &gt;/dev/null\nsudo apt update &amp;&amp; sudo apt install hearth-cli\nhearth-cli login ann\@home\.test --ca &lt;the realm CA certificate&gt;</code></pre>}, 'the install block: the key, the apt line, the install, the sign-in with the realm CA (no letsencrypt here)')
          ->content_like(qr{sudo hearth cert ca}, 'where the CA certificate comes from')
          ->content_like(qr{curl -sS -u ann\@home\.test -X POST 'https://api\.home\.test/api/v1/auth/login' > session\.json}, 'a token from a shell, as the person')
          ->content_like(qr{curl -sS -K ~/\.config/hearth-api/curlrc &#39;https://api\.home\.test/skill/SKILL\.md&#39; &gt; ~/\.claude/skills/hearth-api/SKILL\.md}, 'the skill, fetched with the token')
          ->content_like(qr{hearth-cli blocks add shop\@ann\.home\.test}, 'an example command at the own domain');
        # a plain account: the user groups alone, no mark, no CA word on a letsencrypt suite
        local $t->app->hearth->{features}{certificates} = { manager => 'letsencrypt' };
        my $tp = Test::Mojo->new('Hearth::Login::App'); $tp->app->hearth($t->app->hearth); $tp->app->store($store); $tp->ua->max_redirects(0);
        $tp->post_ok('/login' => form => { email => 'plain@home.test', password => 'open sesame' })->status_is(302);
        $tp->get_ok('/account/api')->status_is(200)->element_exists('#api-auth')->element_exists('#api-blocks')->element_exists_not('#api-admin', 'no admin group for a plain account')
          ->content_unlike(qr/needs the one-hour admin token/, 'no group marked as needing the admin token (the step-up ability itself is there for everyone to read)')->content_unlike(qr/ADMIN_TOKEN/)->element_exists_not('details#api-fleet')->element_exists('details#api-account')
          ->content_like(qr{hearth-cli login plain\@home\.test</code>}, 'the sign-in line as the person, no --ca on a Let\'s Encrypt suite')->content_unlike(qr/ --ca /)->content_unlike(qr/sudo hearth cert ca/);
        # the api feature elsewhere in the realm: the overview names it, the item shows
        delete $t->app->hearth->{features}{api};
        $tk->get_ok('/account')->status_is(200)->element_exists_not('a.sidenav__item[href="/account/api"]');
        $tk->app->fleet_store(FakeFleetStore->new({ json => JSON::PP->new->encode({ features => [qw(api login web)], nodes => [], summary => {}, generated_at => time, written_at => time }), by_host => 'node-a', written_at => time }));
        $tk->get_ok('/account')->status_is(200)->text_is('a.sidenav__item[href="/account/api"]' => 'API', 'a node of the overview runs the api: the item shows');
        $tk->app->fleet_store(undef);
        # no apt source anywhere: the block says who names it
        local $t->app->hearth->{features}{api} = { enabled => JSON::PP::true };
        $tk->get_ok('/account/api')->status_is(200)->content_like(qr{# the realm&#39;s apt source is not named yet \(features\.api\.apt_source\): ask your administrator for its line, then\nsudo apt install hearth-cli}, 'no apt source known: the install block says so');
    }
}

# ---- the second factor at the sign-in, the mail factor, the approve link, trusted browsers (identity 013; docs/login.md "The second factor")
{
    require Hearth::Mailer;
    my @mails;
    my $t3 = Test::Mojo->new('Hearth::Login::App'); $t3->app->hearth($t->app->hearth); $t3->app->store($store); $t3->ua->max_redirects(0); $watch->($t3->app);
    $t3->app->mailer(Hearth::Mailer->new(from => 'noreply@home.test', transport => sub ($from, $to, $msg) { push @mails, { to => $to, msg => $msg }; 1 }));
    local $t3->app->hearth->{features}{login}{admin_second_factor} = JSON::PP::true; delete $t3->app->{admin_second_factor};
    $store->{accounts}{78} = { account_id => 78, email => 'eve@home.test', display_name => 'Eve', status => 'active', roles => 'user', hash => Hearth::Identity::Password::hash('open sesame'), created_at => '2026-12-01 09:00:00+00' };
    $store->{sf_fails} = {};
    my %o = (Origin => 'http://login.home.test');
    # no factor: the sign-in is as it was
    $t3->post_ok('/login' => form => { email => 'eve@home.test', password => 'open sesame', next => '/account' })->status_is(302)->header_is(Location => '/account');
    # the Security block: the mail factor needs a confirmed recovery address outside the realm
    $t3->get_ok('/account')->status_is(200)->content_like(qr/Code by mail<\/h3>\s*<p>Off\. Set a recovery address below and confirm it/)->content_like(qr/Trusted browsers <small>\(0\)/);
    $t3->post_ok('/account/second-factor/mail/on' => \%o)->status_is(400)->text_like('.error' => qr/^Set a recovery address first/);
    # a recovery address saved: the mailbox here hears of it, the new address gets its confirmation link; one inside the realm cannot be the factor
    $t3->post_ok('/account/recovery' => \%o => form => { recovery_email => 'eve.backup@home.test', current => 'open sesame' })->status_is(302)->header_is(Location => '/account#recovery');
    is $mails[-1]{to}, 'eve.backup@home.test', 'the confirmation mail went to the new address'; like $mails[-1]{msg}, qr/^Subject: Confirm your recovery address for home\.test\r$/m;
    is $mails[-2]{to}, 'eve@home.test', 'and the mailbox here heard of the change'; like $mails[-2]{msg}, qr/The recovery address of eve\@home\.test at home\.test is now eve\.backup\@home\.test/;
    $t3->get_ok('/account')->content_like(qr/eve\.backup\@home\.test: not confirmed yet/)->element_exists('#recovery form[action="/account/recovery/confirm"] button', 'send the confirmation again')
      ->content_like(qr/is inside this realm: a mailbox your password opens cannot be the second factor/);
    # the confirmation page: GET shows, POST confirms, once
    my ($ctok) = $mails[-1]{msg} =~ m{/confirm/(\S+)}; ok $ctok, 'a confirm link in the mail';
    $t3->get_ok("/confirm/$ctok")->status_is(200)->text_like('h1' => qr/^Confirm your recovery address$/)->content_like(qr/eve\.backup\@home\.test/)->element_exists("form[action=\"/confirm/$ctok\"] button");
    ok !$store->{accounts}{78}{recovery_confirmed_at}, 'GET confirmed nothing';
    $t3->post_ok("/confirm/$ctok" => \%o)->status_is(200)->text_like('h1' => qr/^Confirmed$/);
    ok $store->{accounts}{78}{recovery_confirmed_at}, 'the button confirmed it'; is $store->{audit}[-1], 'recovery.confirmed:78', 'audited';
    $t3->post_ok("/confirm/$ctok" => \%o)->status_is(410, 'the link works once');
    $t3->post_ok('/account/second-factor/mail/on' => \%o)->status_is(400)->text_like('.error' => qr/is inside this realm's own domains: a mailbox the password opens cannot be the second factor/);
    # an address elsewhere: another address is unconfirmed until its own link; then the factor goes on
    $t3->post_ok('/account/recovery' => \%o => form => { recovery_email => 'eve.backup@elsewhere.test', current => 'open sesame' })->status_is(302);
    ok !$store->{accounts}{78}{recovery_confirmed_at}, 'another address: not confirmed';
    ($ctok) = $mails[-1]{msg} =~ m{/confirm/(\S+)}; $t3->post_ok("/confirm/$ctok" => \%o)->status_is(200);
    $t3->get_ok('/account')->content_like(qr/eve\.backup\@elsewhere\.test: confirmed 2026-12-25 10:00/)->element_exists('#security form[action="/account/second-factor/mail/on"] button', 'the Turn on button');
    $t3->post_ok('/account/second-factor/mail/on' => \%o)->status_is(302)->header_is(Location => '/account#security');
    ok $store->{mail}{78}, 'the mail factor is on'; is $store->{audit}[-1], 'second_factor.enrolled:mail:78';
    is $mails[-1]{to}, 'eve@home.test', 'the mailbox here was told'; like $mails[-1]{msg}, qr/now takes a one-time code mailed to eve\.backup\@elsewhere\.test as its second factor\./;
    $t3->get_ok('/account')->status_is(200)->text_like('.notice' => qr/^A code mailed to eve\.backup\@elsewhere\.test is your second factor from now on\./)
      ->content_like(qr/Second factor: a code by mail to eve\.backup\@elsewhere\.test\. A browser you have not trusted asks for it when you sign in\./)
      ->element_exists('#security form[action="/account/second-factor/send"] button')->element_exists('#security form[action="/account/second-factor/mail/off"] input[name=code]')
      ->element_exists('#recovery input[name=code]', 'changing the recovery address needs a code now');
    $t3->post_ok('/account/recovery' => \%o => form => { recovery_email => 'other@elsewhere.test' })->status_is(400)->text_like('.error' => qr/^Changing the recovery address needs a current code/);
    is $store->{accounts}{78}{recovery_email}, 'eve.backup@elsewhere.test', 'unchanged';
    # sign out; the next sign-in from this browser (not trusted) stops at the second step: a challenge, the attempt cookie, no session
    $t3->get_ok('/logout')->status_is(302);
    $t3->post_ok('/login' => form => { email => 'eve@home.test', password => 'open sesame', next => '/account#tokens' })->status_is(302)->header_is(Location => '/login/second-factor');
    my $att = $t3->tx->res->cookie('hearth_attempt'); ok $att && $att->value, 'the attempt cookie'; ok !$t3->tx->res->cookie('hearth_session'), 'no session yet';
    my ($ch) = grep { $_->{kind} eq 'login' } values %{ $store->{challenges} }; ok $ch, 'one login challenge'; is $ch->{next_path}, '/account#tokens', 'where to go after'; is $ch->{client}, '127.0.0.1';
    $t3->get_ok('/account')->status_is(302)->header_like(Location => qr{^/login}, 'nothing is signed in');
    $t3->get_ok('/login/second-factor')->status_is(200)->text_like('h1' => qr/^Your second factor$/)->content_like(qr/Signing in as eve\@home\.test\. Enter the ten-digit code mailed to e\*\*\*\@elsewhere\.test\./)
      ->element_exists_not('input[name=code]', 'the mail alone: no code box until a code is out')->element_exists('form[action="/login/second-factor/send"] button')->element_exists('a[href="/login"]')
      ->element_exists_not('input[name=trust]')->element_exists('#factor[data-waiting="0"][data-status="/login/second-factor/status"]')->element_exists_not('#approved-form');
    $t3->get_ok('/login/second-factor/status')->status_is(200)->header_is('Cache-Control' => 'no-store')->json_is('/status', 'open');
    # a wrong code is counted; the mail carries a ten-digit code in groups and the approve link, says who asked from where; the page then polls
    $t3->post_ok('/login/second-factor' => \%o => form => { code => '000000' })->status_is(401)->text_like('.error' => qr/^That code is not right\./);
    is $store->{audit}[-1], 'second_factor.failed:78', 'the wrong code is an audit row of the account';
    $t3->post_ok('/login/second-factor/send' => \%o)->status_is(302)->header_is(Location => '/login/second-factor');
    is $mails[-1]{to}, 'eve.backup@elsewhere.test', 'the code mail went to the recovery address'; like $mails[-1]{msg}, qr/^Subject: Your sign-in code for home\.test\r$/m;
    my ($code) = $mails[-1]{msg} =~ /The code: (\d{4} \d{3} \d{3})/; ok $code, 'a ten-digit code, in groups';
    my ($link) = $mails[-1]{msg} =~ m{(https?://[^/\s]+/approve/\S+)}; ok $link, 'and an approve link to this host';
    like $mails[-1]{msg}, qr/a sign-in to eve\@home\.test at home\.test, from 127\.0\.0\.1, a Mojolicious client/, 'who asked, from where, with what';
    like $mails[-1]{msg}, qr/press "This wasn't me": the attempt ends/, 'and what to do if it was not them';
    unlike $mails[-1]{msg}, qr/\Q${\ $att->value}\E/, 'the attempt token is never in the mail';
    is $store->{audit}[-1], 'second_factor.mailed:78';
    $t3->get_ok('/login/second-factor')->status_is(200)->text_like('.notice' => qr/^A code is on its way to e\*\*\*\@elsewhere\.test\. Type it here, or press Approve in the mail/)
      ->element_exists('#factor[data-waiting="1"]')->element_exists('form#approved-form[hidden] input[name=approved][value="1"]', 'the hidden form the poll submits')->content_like(qr/Send again/)->element_exists('form[action="/login/second-factor"] input[name=code][autocomplete=one-time-code]')->element_exists('input[name=trust][value="1"]')->element_exists('button[name=cancel]');
    $t3->get_ok('/login/second-factor/status')->json_is('/status', 'sent');
    $t3->post_ok('/login/second-factor' => \%o => form => { approved => 1 })->status_is(409)->text_like('.error' => qr/^Not approved yet/);
    # the approve page from the mail: GET changes nothing; "This wasn't me" ends the attempt and spends the link
    my ($ltok) = $link =~ m{/approve/(\S+)};
    $t3->get_ok("/approve/$ltok")->status_is(200)->header_is('Cache-Control' => 'no-store')->text_like('h1' => qr/^Approve this sign-in\?$/)
      ->content_like(qr/A sign-in for <strong>eve\@home\.test<\/strong> is waiting for its second factor: from 127\.0\.0\.1 \(a Mojolicious client\), \d+ s ago\./)
      ->element_exists('button[name=decision][value=approve]')->element_exists('button[name=decision][value=refuse]');
    is $ch->{status}, 'sent', 'GET approved nothing';
    $t3->get_ok('/approve/nonsense')->status_is(404)->text_like('h1' => qr/^This link has expired$/);
    $t3->post_ok("/approve/$ltok" => \%o => form => { decision => 'refuse' })->status_is(200)->text_like('h1' => qr/^Ended$/)->content_like(qr/Someone who is not you knows the password of eve\@home\.test/);
    is $ch->{status}, 'refused', 'refused'; is $store->{audit}[-1], 'second_factor.refused:78', 'audited';
    $t3->get_ok('/login/second-factor/status')->json_is('/status', 'refused');
    $t3->post_ok("/approve/$ltok" => \%o => form => { decision => 'approve' })->status_is(410, 'the link is spent');
    $t3->post_ok('/login/second-factor' => \%o => form => { code => $code })->status_is(302)->header_is(Location => '/login', 'a refused attempt takes the code no more: back to the form');
    $t3->get_ok('/login')->status_is(200)->text_like('.notice' => qr/^That sign-in has run out: sign in again\.$/);
    # again: the password, the mailed code typed with its spaces, "trust this browser" -- the session, proved, and the trusted-browser cookie
    $t3->post_ok('/login' => form => { email => 'eve@home.test', password => 'open sesame', next => '/account' })->status_is(302)->header_is(Location => '/login/second-factor');
    $t3->post_ok('/login/second-factor/send' => \%o)->status_is(302);
    ($code) = $mails[-1]{msg} =~ /The code: (\d{4} \d{3} \d{3})/;
    $t3->post_ok('/login/second-factor' => \%o => form => { code => $code, trust => 1 })->status_is(302)->header_is(Location => '/account');
    my $sid = $t3->tx->res->cookie('hearth_session'); ok $sid && $sid->value, 'the session cookie now'; my $bc = $t3->tx->res->cookie('hearth_browser'); ok $bc && $bc->value, 'and the trusted-browser cookie';
    ok $store->{browsers}{ $bc->value }, 'the browser is kept'; is $store->{browsers}{ $bc->value }{account_id}, 78, 'bound to the account'; is $store->{browsers}{ $bc->value }{name}, 'a Mojolicious client', 'named from its user agent';
    ok $store->{sessions}{ $sid->value }{second_factor_epoch}, 'the session proved the factor at sign-in'; is $store->{audit}[-1], 'login.ok:78';
    ok !$t3->tx->res->cookie('hearth_attempt') || !$t3->tx->res->cookie('hearth_attempt')->value, 'the attempt cookie is dropped';
    $t3->get_ok('/account')->status_is(200)->content_like(qr/Trusted browsers <small>\(1\)<\/small>/)->content_like(qr/a Mojolicious client \(this one\)/)
      ->element_exists('#security form[action="/account/browsers/forget"] input[name=id]')->element_exists('#security form[action="/account/browsers/forget"] input[name=all]');
    # the mail factor off needs a current code: the Security block's "Send me a code" mails one for this session (the step-up's subject)
    $t3->post_ok('/account/second-factor/mail/off' => \%o => form => { code => '1111111111' })->status_is(400)->text_like('.error' => qr/^That code is not right/);
    $t3->post_ok('/account/second-factor/send' => \%o)->status_is(302)->header_is(Location => '/account#security');
    like $mails[-1]{msg}, qr/^Subject: Your code for the admin page at home\.test\r$/m, 'a code for the session'; ($code) = $mails[-1]{msg} =~ /The code: (\d{4} \d{3} \d{3})/;
    $t3->get_ok('/account')->text_like('.notice' => qr/^A code is on its way to e\*\*\*\@elsewhere\.test\. It works for ten minutes, here and on the admin page\.$/)->content_like(qr/A code was mailed to e\*\*\*\@elsewhere\.test \d+ s ago/);
    # the recovery address changes with that code (the factor goes with the old address), then the factor is put back for the rest
    $t3->post_ok('/account/recovery' => \%o => form => { recovery_email => 'eve.backup@elsewhere.test', code => 'x' })->status_is(302, 'the same address: nothing to do, no code looked at');
    $t3->post_ok('/account/second-factor/mail/off' => \%o => form => { code => $code })->status_is(302); ok !$store->{mail}{78}, 'off';
    $t3->get_ok('/account')->text_like('.notice' => qr/^The code by mail is turned off\. Your account has no second factor now\.$/);
    $t3->post_ok('/account/second-factor/mail/off' => \%o => form => { code => $code })->status_is(400)->text_like('.error' => qr/^The mail factor is not on\.$/);
    $t3->post_ok('/account/second-factor/mail/on' => \%o)->status_is(302); ok $store->{mail}{78}, 'on again';
    # sign out, sign in again: the trusted browser skips the factor (and says so in the audit); Forget it and the next sign-in asks
    $t3->get_ok('/logout')->status_is(302);
    $t3->post_ok('/login' => form => { email => 'eve@home.test', password => 'open sesame', next => '/account' })->status_is(302)->header_is(Location => '/account', 'a trusted browser: straight in');
    ok $t3->tx->res->cookie('hearth_session'), 'with a session';
    my ($handle) = map { $_->{id} } values %{ $store->{browsers} };
    $t3->post_ok('/account/browsers/forget' => \%o => form => { id => 'nonsense' })->status_is(302); is scalar(keys %{ $store->{browsers} }), 1, 'an unknown handle forgets nothing';
    $t3->post_ok('/account/browsers/forget' => \%o => form => { id => $handle })->status_is(302); is scalar(keys %{ $store->{browsers} }), 0, 'forgotten'; is $store->{audit}[-1], 'browser.forgotten:78';
    $t3->get_ok('/account')->text_like('.notice' => qr/^The browser is forgotten: it asks for the second factor at its next sign-in\.$/);
    $t3->get_ok('/logout')->status_is(302);
    $t3->post_ok('/login' => form => { email => 'eve@home.test', password => 'open sesame' })->status_is(302)->header_is(Location => '/login/second-factor', 'asked again');
    # the Approve button, from another device: the attempt is approved, the laptop's poll sees it, the hidden form finishes the sign-in -- the phone is not signed in
    $_ -= 3601 for @{ $store->{mailed}{78} };     # the hour of the three mails above has passed
    $t3->post_ok('/login/second-factor/send' => \%o)->status_is(302);
    ($link) = $mails[-1]{msg} =~ m{(https?://[^/\s]+/approve/\S+)}; ($ltok) = $link =~ m{/approve/(\S+)};
    my $phone = Test::Mojo->new('Hearth::Login::App'); $phone->app->hearth($t->app->hearth); $phone->app->store($store); $phone->ua->max_redirects(0);
    $phone->post_ok("/approve/$ltok" => \%o => form => { decision => 'approve' })->status_is(200)->text_like('h1' => qr/^Approved$/)->content_like(qr/This device is not signed in by this/);
    ok !$phone->tx->res->cookie('hearth_session'), 'the phone got no session'; is $store->{audit}[-1], 'second_factor.approved:78';
    $t3->get_ok('/login/second-factor/status')->json_is('/status', 'approved');
    $t3->get_ok('/login/second-factor')->status_is(200)->element_exists('form#approved-form input[name=approved]')->content_like(qr/Approved from the mail\./)->element_exists_not('input[name=code]');
    $t3->post_ok('/login/second-factor' => \%o => form => { approved => 1 })->status_is(302)->header_is(Location => '/', 'no next: home');
    ok $t3->tx->res->cookie('hearth_session'), 'the laptop is signed in';
    $t3->post_ok('/login/second-factor' => \%o => form => { approved => 1 })->status_is(302)->header_is(Location => '/login', 'the attempt is spent: once');
    # cancel drops an attempt; the fourth mail in an hour is refused
    $t3->get_ok('/logout')->status_is(302);
    $t3->post_ok('/login' => form => { email => 'eve@home.test', password => 'open sesame' })->status_is(302);
    $t3->post_ok('/login/second-factor/send' => \%o)->status_is(302, 'the second mail of this hour');
    $t3->post_ok('/login/second-factor/send' => \%o)->status_is(302, 'the third');
    $t3->post_ok('/login/second-factor/send' => \%o)->status_is(429)->text_like('.error' => qr/^Three codes an hour: wait before asking for another\.$/);
    $t3->post_ok('/login/second-factor' => \%o => form => { cancel => 1 })->status_is(302)->header_is(Location => '/login');
    is scalar(grep { $_->{status} !~ /^(?:used|refused)$/ } values %{ $store->{challenges} }), 0, 'the attempt is gone';
    # an administrator with the mail factor alone: the sign-in's proof is fresh for the admin page; an hour on, the step-up by mail with the Approve button
    @$_{qw(recovery_email recovery_confirmed_at)} = ('ann.backup@elsewhere.test', '2026-12-25 11:00:00+00') for $store->{accounts}{1}; $store->{mail}{1} = { address => 'ann.backup@elsewhere.test', enrolled_at => '2026-12-25 11:00:00+00' };
    my $ta = Test::Mojo->new('Hearth::Login::App'); $ta->app->hearth($t->app->hearth); $ta->app->store($store); $ta->ua->max_redirects(0); $ta->app->mailer($t3->app->mailer);
    $ta->post_ok('/login' => form => { email => 'ann@home.test', password => 'open sesame' })->status_is(302)->header_is(Location => '/login/second-factor');
    $ta->post_ok('/login/second-factor/send' => \%o)->status_is(302); ($code) = $mails[-1]{msg} =~ /The code: (\d{4} \d{3} \d{3})/;
    $ta->post_ok('/login/second-factor' => \%o => form => { code => $code })->status_is(302)->header_is(Location => '/');
    my $asid = $ta->tx->res->cookie('hearth_session')->value;
    $ta->get_ok('/admin')->status_is(200, 'the sign-in proved the factor: the admin page opens within the hour');
    $store->{sessions}{$asid}{second_factor_epoch} = time - 3601;
    $ta->get_ok('/admin')->status_is(302)->header_is(Location => '/second-factor?next=%2Fadmin', 'an hour on: the step-up');
    $ta->get_ok('/second-factor?next=/admin')->status_is(200)->text_like('h1' => qr/^Confirm it is you$/)->content_like(qr/Enter the ten-digit code mailed to a\*\*\*\@elsewhere\.test\./)
      ->element_exists('form[action="/second-factor/send"] button')->element_exists_not('input[name=trust]', 'no trusting a browser for the step-up')->element_exists('#factor[data-status="/second-factor/status"]');
    $ta->post_ok('/second-factor/send' => \%o => form => { next => '/admin' })->status_is(302)->header_is(Location => '/second-factor?next=%2Fadmin');
    like $mails[-1]{msg}, qr/^Subject: Your code for the admin page at home\.test\r$/m; like $mails[-1]{msg}, qr/the admin page of home\.test \(or an admin command of hearth-cli\)/, 'the step-up mail says what asked';
    ($link) = $mails[-1]{msg} =~ m{(https?://[^/\s]+/approve/\S+)}; ($ltok) = $link =~ m{/approve/(\S+)};
    $ta->get_ok('/second-factor/status')->status_is(200)->json_is('/status', 'sent');
    $ta->get_ok('/second-factor?next=/admin')->status_is(200)->element_exists('#factor[data-waiting="1"]')->element_exists('form#approved-form[hidden]');
    $phone->get_ok("/approve/$ltok")->status_is(200)->text_like('h1' => qr/^Approve this step-up\?$/)->content_like(qr/The admin page \(or an admin command\) for <strong>ann\@home\.test<\/strong>/);
    $phone->post_ok("/approve/$ltok" => \%o => form => { decision => 'approve' })->status_is(200)->text_like('h1' => qr/^Approved$/);
    $ta->get_ok('/second-factor/status')->json_is('/status', 'approved');
    $ta->post_ok('/second-factor' => \%o => form => { approved => 1, next => '/admin' })->status_is(302)->header_is(Location => '/admin');
    is $store->{audit}[-1], 'admin.step_up:1:mail:0', 'stepped up by mail';
    $ta->get_ok('/admin')->status_is(200, 'and the admin page opens');
    $ta->post_ok('/second-factor' => \%o => form => { approved => 1, next => '/admin' })->status_is(409, 'the approval is spent');
    $ta->get_ok('/account')->content_like(qr/<li>2026-12-23 \d\d:\d\d .{1,3} on the admin page with a mailed code .{1,3} from 127\.0\.0\.1<\/li>/, 'the Security block lists the step-up');
    $ta->get_ok('/admin/accounts/show?email=ann%40home.test')->status_is(200)->content_like(qr/<dt>Second factor<\/dt><dd>a code by mail to ann\.backup\@elsewhere\.test since 2026-12-25 11:00/, 'the admin page says who has what enrolled');
    # an operator's mark: a required account without a factor lands on the Security block at sign-in
    $store->{accounts}{78}{second_factor_required} = 1; delete $store->{mail}{78};
    $t3->post_ok('/login' => form => { email => 'eve@home.test', password => 'open sesame', next => '/account#tokens' })->status_is(302)->header_is(Location => '/account#security', 'required, none: to Security');
    $t3->get_ok('/account')->text_like('.notice' => qr/^Your account must have a second factor: set up an authenticator app or the code by mail here\.$/)->content_like(qr/An operator requires one of this account: set one up below\./);
    delete $store->{accounts}{78}{second_factor_required};
    # ---- identity 014: the mark's clock and the grace (features.login.second_factor_grace_days, 7). Within it: a full session, the
    # notice says how long is left, the Security block carries the banner, the admin page marks the account. Past it: an
    # enrolment-only session -- /whoami and /auth answer 401 (every other site bounces to the login), the login's form sends it
    # to the Security block, the account page opens and says so; the app's first code clears the mark in the same request.
    @{ $store->{accounts}{78} }{qw(second_factor_required second_factor_required_epoch)} = (1, time - 86400);
    $t3->post_ok('/login' => form => { email => 'eve@home.test', password => 'open sesame', next => '/account#tokens' })->status_is(302)->header_is(Location => '/account#security', 'within the grace: to Security');
    my $eve_sid = $t3->tx->res->cookie('hearth_session')->value;
    ok !$store->{sessions}{$eve_sid}{enrol_only}, 'a full session';
    $t3->get_ok('/account')->status_is(200)->text_like('.notice' => qr/^Your account must have a second factor within 6 days \(by \d{4}-\d\d-\d\d \d\d:\d\d\): set up an authenticator app or the code by mail here\.$/, 'the notice says how long is left')
       ->text_like('#grace.banner--warn' => qr/^Your account must have a second factor within 6 days \(by \d{4}-\d\d-\d\d \d\d:\d\d\): set one up below\. After that a sign-in without one may only do that\.$/, 'the Security block carries the banner')
       ->content_like(qr/Second factor: none\. A second factor is required since \d{4}-\d\d-\d\d \d\d:\d\d; the grace ends \d{4}-\d\d-\d\d \d\d:\d\d \(6 days left\): set one up below\./, 'and the state in words');
    $t3->get_ok('/whoami')->status_is(200)->json_is('/email', 'eve@home.test', 'within the grace: every site opens');
    $t3->get_ok('/auth')->status_is(200);
    $ta->get_ok('/admin/accounts?q=eve')->status_is(200)->content_like(qr/eve\@home\.test.*second factor missing: the grace ends \d{4}-\d\d-\d\d \d\d:\d\d/s, 'the admin page\'s list marks the account');
    $ta->get_ok('/admin/accounts/show?email=eve%40home.test')->status_is(200)->content_like(qr/<dt>Second factor<\/dt><dd>none; required since \d{4}-\d\d-\d\d \d\d:\d\d; the grace ends \d{4}-\d\d-\d\d \d\d:\d\d \(6 days left\)/, 'and the account page says since when');
    # the grace run (the config says 0 days): the sign-in is an enrolment-only session
    $t3->app->{second_factor_grace_days} = 0;
    $t3->post_ok('/login' => form => { email => 'eve@home.test', password => 'open sesame', next => '/account#tokens' })->status_is(302)->header_is(Location => '/account#security', 'past the grace: to Security still');
    $eve_sid = $t3->tx->res->cookie('hearth_session')->value;
    is $store->{sessions}{$eve_sid}{enrol_only}, 1, 'an enrolment-only session';
    $t3->get_ok('/whoami')->status_is(401)->json_is('/error', 'this sign-in may only set up a second factor', '/whoami: nobody');
    $t3->get_ok('/auth')->status_is(401)->json_is('/error', 'this sign-in may only set up a second factor', '/auth: nobody, so every site behind the login bounces');
    $t3->get_ok('/login?next=%2Fdrive')->status_is(302)->header_is(Location => '/account#security', 'the login\'s form sends such a session to the Security block, never the form');
    $t3->get_ok('/account')->status_is(200)->text_like('.notice' => qr/^Your sign-in is limited to setting up a second factor: set up an authenticator app or the code by mail here, and you are through\.$/)
       ->text_like('#grace.banner--error' => qr/^Your sign-in is limited to setting up a second factor: it has been required of this account since \d{4}-\d\d-\d\d \d\d:\d\d and the grace ended \d{4}-\d\d-\d\d \d\d:\d\d\. Set one up below and you are through\.$/, 'the account page opens and says so');
    $ta->get_ok('/admin/accounts?q=eve')->content_like(qr/second factor missing: the grace ends /, 'the admin agent keeps its own grace (its app was built with seven days)');
    $t3->get_ok('/oauth/authorize?response_type=code&client_id=nonsense&redirect_uri=x')->status_is(400, 'an unknown client is still refused first');
    $store->{oauth_clients}{limited} = { client_id => 'limited', name => 'Limited', secret_hash => Digest::SHA::sha256_hex('s'), redirect_uri => 'https://app.home.test/cb' };
    $t3->get_ok('/oauth/authorize?response_type=code&client_id=limited&redirect_uri=https%3A%2F%2Fapp.home.test%2Fcb')->status_is(302)->header_like(Location => qr{^/login\?next=}, 'the OAuth door treats such a session as nobody: to the login (which sends it to enrol)');
    # the app's first code on that session, and it is through
    $t3->post_ok('/account/second-factor/totp' => \%o)->status_is(200);
    my $eve_secret = $store->{factors}{78}{secret};
    $t3->post_ok('/account/second-factor/confirm' => \%o => form => { code => Hearth::Identity::TOTP::code($eve_secret, time) })->status_is(302)->header_is(Location => '/account#security');
    ok !$store->{sessions}{$eve_sid}{enrol_only}, 'the mark on the session is cleared by the request that confirmed the app';
    $t3->get_ok('/account')->text_like('.notice' => qr/^Your authenticator app is enrolled\. Your sign-in is no longer limited: everything is open to you again\.$/)->element_exists_not('#grace', 'no banner once a factor is enrolled')
       ->content_like(qr/Second factor: an authenticator app\..*A second factor is required of this account since \d{4}-\d\d-\d\d \d\d:\d\d\./, 'the state with a factor: since when');
    $t3->get_ok('/whoami')->status_is(200)->json_is('/email', 'eve@home.test', 'and every site opens again');
    $ta->get_ok('/admin/accounts?q=eve')->content_unlike(qr/second factor missing/, 'the list no longer marks eve');
    delete $t3->app->{second_factor_grace_days};
    # a plain account is untouched throughout, and the admin role grants the mark on the admin page when the realm asks for it
    $store->{accounts}{79} = { account_id => 79, email => 'pat@home.test', display_name => 'Pat', status => 'active', roles => 'user', hash => Hearth::Identity::Password::hash('open sesame'), created_at => '2026-12-01 09:00:00+00' };
    my $tp = Test::Mojo->new('Hearth::Login::App'); $tp->app->hearth($t->app->hearth); $tp->app->store($store); $tp->ua->max_redirects(0); $tp->app->{second_factor_grace_days} = 0;
    $tp->post_ok('/login' => form => { email => 'pat@home.test', password => 'open sesame', next => '/account#tokens' })->status_is(302)->header_is(Location => '/account#tokens', 'a plain account: straight to next, no grace at all');
    $tp->get_ok('/whoami')->status_is(200)->json_is('/email', 'pat@home.test'); $tp->get_ok('/account')->status_is(200)->element_exists_not('#grace');
    $ta->app->{admin_second_factor} = 1;
    $ta->post_ok('/admin/accounts/role' => \%o => form => { email => 'pat@home.test', role => 'admin', action => 'grant' })->status_is(302);
    is_deeply $store->{grants}[-1][2], { admin_second_factor => 1 }, 'the page passes the switch (on) to the store'; is $store->{accounts}{79}{second_factor_required}, 1, 'the admin role marks pat';
    $ta->get_ok('/admin/accounts/show?email=pat%40home.test')->text_like('.notice' => qr/^pat\@home\.test: admin granted\. A second factor is required of an administrator: 7 days of grace to set one up, then a sign-in without one may only do that\.$/, 'the notice says what the role brings');
    delete $ta->app->{admin_second_factor};
    delete $store->{accounts}{79}; delete $store->{factors}{78}; delete @{ $store->{accounts}{78} }{qw(second_factor_required second_factor_required_epoch)};
}
# the mail texts and the browser names, as pure functions
{
    require Hearth::Identity::FactorMail;
    my %m = Hearth::Identity::FactorMail::code_mail(bd => 'home.test', email => 'eve@home.test', code => '1234567890', link => 'https://login.home.test/approve/x', kind => 'login', client => '203.0.113.9', browser => 'Firefox on Linux', minutes => 10);
    is $m{subject}, 'Your sign-in code for home.test'; like $m{body}, qr/The code: 1234 567 890\n/, 'the code in groups'; like $m{body}, qr/from 203\.0\.113\.9, Firefox on Linux/;
    is +(Hearth::Identity::FactorMail::code_mail(bd => 'home.test', email => 'a@home.test', code => '1', link => 'l', kind => 'step-up'))[1], 'Your code for the admin page at home.test', 'the step-up subject';
    is Hearth::Identity::Store::browser_name('Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0'), 'Firefox on Linux';
    is Hearth::Identity::Store::browser_name('Mozilla/5.0 (Linux; Android 15; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36'), 'Chrome on Android', 'Chrome before Safari';
    is Hearth::Identity::Store::browser_name('Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1'), 'Safari on an iPhone';
    is Hearth::Identity::Store::browser_name('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0'), 'Edge on Windows';
    is Hearth::Identity::Store::browser_name('hearth-cli/0.103.0 (Linux 6.8.0)'), 'hearth-cli on Linux'; is Hearth::Identity::Store::browser_name('curl/8.5.0'), 'curl'; is Hearth::Identity::Store::browser_name(undef), 'a browser';
    is Hearth::Identity::Store::mask_address('eve.backup@elsewhere.test'), 'e***@elsewhere.test'; is Hearth::Identity::Store::mask_address('nonsense'), '';
    ok Hearth::Identity::Store::in_suite('a@home.test', ['home.test']); ok Hearth::Identity::Store::in_suite('a@ann.home.test', ['home.test']), 'an account\'s own domain'; ok Hearth::Identity::Store::in_suite('a@Mail.Example', ['home.test', 'mail.example']);
    ok !Hearth::Identity::Store::in_suite('a@elsewhere.test', ['home.test']); ok !Hearth::Identity::Store::in_suite('a@nothome.test', ['home.test']), 'a longer name is not under it';
}

# ---- the phone app's connect link and QR (docs/login.md "The phone app: the connect link and the QR"): the page for anyone, the PNG,
# the account page's "Get the app" block, /.well-known/assetlinks.json, the settings and their checks
{
    require Hearth::Login::Connect;
    my $tc = Test::Mojo->new('Hearth::Login::App'); $tc->app->hearth($t->app->hearth); $tc->app->store($store); $tc->ua->max_redirects(0);
    my $have_qr = Hearth::Login::Connect::qr_available();
    # the page: the same for an account and for an address nobody has -- nothing is looked up
    for my $u ('ann@home.test', 'Nobody.Here@elsewhere.test') {
        my $e = Mojo::Util::url_escape(lc $u);
        $tc->get_ok('/app/connect?u=' . Mojo::Util::url_escape($u))->status_is(200)->text_is('h1' => 'Hearth for Android')->content_like(qr/This is the sign-in link for <strong>\Q${\ lc $u}\E<\/strong> on <strong>home\.test<\/strong>/, "the page for $u")
           ->element_exists(qq{a.btn-primary[href="hearth://connect?bd=home.test&u=$e"]}, 'the scheme link on the button')->element_exists(qq{a.btn-ghost[href="intent://connect?bd=home.test&u=$e#Intent;scheme=hearth;end"]}, 'the intent link without a package or a store: the scheme alone')
           ->element_exists(qq{img.qr[src="/app/qr?u=$e"][width=320]}, 'the QR of this link')->element_exists('a[href="https://github.com/permittivity2/hearth-android"]', 'the stock source link')->element_exists_not('a[href*="play"]', 'no store link until one is set')
           ->content_like(qr/nothing of yours is in this link but the address/)->element_exists_not('nav.sidenav--page', 'no bar: nobody is signed in')->element_exists_not('.topbar .account-menu');
    }
    $tc->get_ok('/app/connect')->status_is(200)->content_like(qr/This is the sign-in link for the Hearth realm at <strong>home\.test<\/strong>/, 'no address: the realm alone')->element_exists('a.btn-primary[href="hearth://connect?bd=home.test"]')->element_exists_not('img.qr', 'and no QR to show');
    $tc->get_ok('/app/connect?u=a%26b%40home.test')->status_is(200)->content_like(qr/<strong>a&amp;b\@home\.test<\/strong>/, 'the address is escaped')->element_exists('a.btn-primary[href="hearth://connect?bd=home.test&u=a%26b%40home.test"]', 'and encoded in the links');
    $tc->get_ok('/app/connect?u=%3Cscript%3Ealert(1)%3C/script%3E')->status_is(400)->text_like('.error' => qr/That is not an email address/, 'not an address: 400 and the page for the realm alone')->content_unlike(qr/<script>alert/)->element_exists('a.btn-primary[href="hearth://connect?bd=home.test"]');
    $tc->get_ok('/app/connect?u=' . ('a' x 300) . '%40home.test')->status_is(400, 'too long for an address');
    # the QR: a PNG about 320 px wide, cached a day; the same link encoded as the page shows
    $tc->get_ok('/app/qr?u=ann%40home.test');
    if ($have_qr) {
        $tc->status_is(200)->header_is('Content-Type' => 'image/png')->header_is('Cache-Control' => 'public, max-age=86400');
        my $png = $tc->tx->res->body; like $png, qr/^\x89PNG\r\n\x1a\n/, 'a PNG';
        my ($w, $h) = unpack 'NN', substr($png, 16, 8); ok $w >= 280 && $w <= 360 && $w == $h, "about 320 px square ($w x $h)";
        is $png, Hearth::Login::Connect::qr_png('https://account.home.test/app/connect?u=ann%40home.test'), 'the connect link itself is what it encodes';
        require Imager; my $img = Imager->new; ok $img->read(data => $png, type => 'png'), 'readable';
        is $img->getpixel(x => 1, y => 1)->rgba, 255, 'a white quiet zone around it'; is Hearth::Login::Connect::QR_MARGIN(), 4, 'of four modules';
    }
    else { $tc->status_is(503)->content_like(qr/libimager-qrcode-perl/, 'no Imager::QRCode here: 503 saying so'); diag 'Imager::QRCode is not installed: the PNG itself is not checked here (apt install libimager-qrcode-perl)' }
    $tc->get_ok('/app/qr?u=nonsense')->status_is(400)->content_like(qr/u must be an email address/); $tc->get_ok('/app/qr')->status_is(400);
    # assetlinks.json: [] until the package and a fingerprint are set
    $tc->get_ok('/.well-known/assetlinks.json')->status_is(200)->header_is('Content-Type' => 'application/json;charset=UTF-8')->header_is('Cache-Control' => 'public, max-age=3600')->json_is('' => [], 'nothing named: an empty list');
    # the account page's block, for a signed-in account: the link with its Copy, the QR, the bar's item
    $store->create(email => 'phone@home.test', display_name => 'Phone', secret_hash => Hearth::Identity::Password::hash('open sesame'), roles => ['user']);
    $tc->post_ok('/login' => form => { email => 'phone@home.test', password => 'open sesame', next => '/account' })->status_is(302)->header_is(Location => '/account');
    $tc->get_ok('/account')->status_is(200)->text_is('nav.sidenav--page a.sidenav__item[href="#app"]' => 'Get the app', 'the bar\'s item')->text_is('section#app h2.panel__title' => 'Get the app')
      ->element_exists('section#app .copyrow input[readonly][value="https://account.home.test/app/connect?u=phone%40home.test"]', 'the link as text')->element_exists('section#app .copyrow button.copy[data-copy="https://account.home.test/app/connect?u=phone%40home.test"]', 'with its Copy')
      ->content_like(qr/your password is typed there, never in the app/)->content_like(qr/does your mail, your files and your notes/)->element_exists('section#app a[href="https://github.com/permittivity2/hearth-android"]');
    if ($have_qr) { $tc->element_exists('section#app img.qr--connect[src="/app/qr?u=phone%40home.test"]', 'the QR') } else { $tc->content_like(qr/The QR cannot be drawn on this node/) }
    like $tc->tx->res->body, qr/button\.copy/, 'the Copy script is on the page';
    # the settings: the app named with its fingerprints and a store; and switched off
    my %cfg = %{ $t->app->hearth };
    my $fp = join ':', ('AB') x 32;
    my $tn = Test::Mojo->new('Hearth::Login::App'); $tn->app->store($store); $tn->ua->max_redirects(0);
    $tn->app->hearth({ %cfg, features => { login => { %{ $cfg{features}{login} }, app => { package => 'com.example.app', android_url => 'https://play.example/store/apps/details?id=com.example.app', github_url => 'https://git.example/me/hearth-android', sha256_fingerprints => [ lc $fp ] } } } });
    $tn->get_ok('/.well-known/assetlinks.json')->status_is(200)->json_is('/0/relation' => ['delegate_permission/common.handle_all_urls'])->json_is('/0/target/namespace' => 'android_app')->json_is('/0/target/package_name' => 'com.example.app')->json_is('/0/target/sha256_cert_fingerprints' => [$fp], 'the package and its fingerprint, upper-cased');
    $tn->get_ok('/app/connect?u=ann%40home.test')->status_is(200)->element_exists('a.btn-ghost[href="intent://connect?bd=home.test&u=ann%40home.test#Intent;scheme=hearth;package=com.example.app;S.browser_fallback_url=https%3A%2F%2Fplay.example%2Fstore%2Fapps%2Fdetails%3Fid%3Dcom.example.app;end"]', 'the intent link names the package and falls back to the store')
       ->element_exists('a[href="https://play.example/store/apps/details?id=com.example.app"]', 'Get it on Google Play')->element_exists('a[href="https://git.example/me/hearth-android"]', 'the fork\'s source');
    $tn->app->hearth({ %cfg, features => { login => { %{ $cfg{features}{login} }, app => { enabled => 0 } } } });
    $tn->get_ok('/app/connect?u=ann%40home.test')->status_is(404)->content_like(qr/does not offer the phone app/, 'switched off: no page'); $tn->get_ok('/app/qr?u=ann%40home.test')->status_is(404);
    $tn->get_ok('/.well-known/assetlinks.json')->status_is(200)->json_is('' => [], 'assetlinks still answers');
    $tn->post_ok('/login' => form => { email => 'phone@home.test', password => 'open sesame', next => '/account' })->status_is(302)->header_is(Location => '/account');
    $tn->get_ok('/account')->status_is(200)->element_exists_not('section#app')->element_exists_not('nav.sidenav--page a[href="#app"]', 'switched off: no block, no item');
    # the feature's check names a bad setting
    my $bad = Hearth::Login->new(cli => $cli, name => 'login', config => $cfg, fcfg => { enabled => 1, app => { enabled => 'maybe', package => 'nodots', android_url => 'ftp://x', sha256_fingerprints => 'AB:CD', nope => 1 } }, runner => $runner, http => $http); $bad->{wait_tries} = 2;
    is_deeply [ grep { /features\.login\.app/ } @{ $bad->check->{problems} } ],
              [ "features.login.app.enabled must be true or false (got 'maybe')", 'features.login.app.package must be an Android application id (reverse-domain words, like com.example.app)', 'features.login.app.android_url must be an https address',
                'features.login.app.sha256_fingerprints must be a list of SHA-256 fingerprints (AA:BB:...)', "features.login.app: unknown key 'nope'" ], 'every bad setting named';
    my $named = Hearth::Login->new(cli => $cli, name => 'login', config => $cfg, fcfg => { enabled => 1, app => { package => 'com.example.app' } }, runner => $runner, http => $http); $named->{wait_tries} = 2;
    is_deeply $named->check->{problems}, [], 'a package alone is fine'; like join("\n", @{ $named->check->{notes} }), qr/no signing fingerprint is set/, 'but the doctor notes the https link opens a browser until a fingerprint is set';
    is_deeply [ Hearth::Login::Connect::setting_problems({ app => 'yes' }) ], ['features.login.app must be a mapping: enabled, package, android_url, github_url, sha256_fingerprints, entry_code'];
    is_deeply Hearth::Login::Connect::settings({ base_domain => 'home.test' }), { enabled => 1, package => '', android_url => '', github_url => 'https://github.com/permittivity2/hearth-android', sha256_fingerprints => [] }, 'the defaults: on, no package, no store, the stock source';
    is Hearth::Login::Connect::connect_url('home.test', 'Ann+1@Home.test'), 'https://account.home.test/app/connect?u=ann%2B1%40home.test', 'the link: the address lower-cased and encoded';
    is Hearth::Login::Connect::scheme_url('home.test'), 'hearth://connect?bd=home.test'; ok Hearth::Login::Connect::email_ok('a.b@c.example'); ok !Hearth::Login::Connect::email_ok('a@b'); ok !Hearth::Login::Connect::email_ok('a"b@c.example'); ok !Hearth::Login::Connect::email_ok(undef);
    is_deeply Hearth::Login::Connect::api_block('home.test', 'ann@home.test', Hearth::Login::Connect::settings({})), { connect_url => 'https://account.home.test/app/connect?u=ann%40home.test', android_url => undef, github_url => 'https://github.com/permittivity2/hearth-android' }, 'the API\'s block';
    is_deeply [ Hearth::Login::Connect::welcome_parts({ base_domain => 'home.test', features => { login => { app => { enabled => 0 } } } }, 'a@home.test') ], [], 'off: nothing for the welcome mail';
}

done_testing;
