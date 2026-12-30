package Hearth::Login::App::Controller::Invites;
# the login's controller lives in Hearth::Login::App (Hearth::Login::App::Controller::Main): this one extends it
BEGIN { require Hearth::Login::App unless Hearth::Login::App::Controller::Main->can('new') }
use Mojo::Base 'Hearth::Login::App::Controller::Main', -signatures;
use Mojo::Util ();
use Hearth::Util ();
use Hearth::Identity::Password;
use Hearth::Identity::Standing ();
use Hearth::Identity::Invites ();
use Hearth::Identity::Credit ();

# The login's half of invites and standing (docs/invites.md, docs/login.md "Invites"):
#
#   POST /invites/send            address [, back]: the invite box in every page's header posts here, from any site of the
#                                 realm -- the answer is JSON for the box's script (CORS for the realm's own sites, with the
#                                 cookie), a small page with a link back for a browser without it
#   GET  /invite/<token>          the page the invite's mail links to: choose a name at <base_domain> and a password
#   POST /invite/<token>          the account is made (invited by the sender, the invited address its recovery address), signed
#                                 in, and sent to the account page
#   POST /account/invites/revoke  invite_id: withdraw an invite that is out
#   GET  /standing                what a limited or banned account sees: why, since when, what it means, a box to write to
#                                 the administrators (whathappened@<base_domain>); a banned account is sent here from every page
#   POST /standing/write          text: the words go to whathappened@<base_domain> (three a day)
#
# The account page's Standing and Invites blocks are these templates too (included by account.html.ep).

sub standing_store ($c) { return $c->app->standing }

# CORS for the invite box on another site of the realm: the Origin must be a host under base_domain
sub cors ($c) {
    my $o = $c->req->headers->origin // '';
    my ($host) = $o =~ m{^https?://([^/:]+)(?::\d+)?$} ? lc $1 : ('');
    my $bd = $c->app->base_domain;
    return 0 unless length $host && ($host eq $bd || $host =~ /\.\Q$bd\E$/);
    my $h = $c->res->headers;
    $h->header('Access-Control-Allow-Origin' => $o); $h->header('Access-Control-Allow-Credentials' => 'true'); $h->append(Vary => 'Origin');
    return 1;
}
sub wants_json ($c) { return (($c->req->headers->accept // '') =~ m{application/json}) ? 1 : 0 }

# the words of the box after a change: the placeholder, and whether it stays open
sub box_words ($bar) {
    return 'No invites' unless ref $bar eq 'HASH';
    my $n = $bar->{left} // 0;
    return 'Invites: unlimited' if $bar->{open} && $bar->{unlimited};
    return 'You have ' . $n . ' invite' . ($n == 1 ? '' : 's') . ' left' if $bar->{open};
    return 'Invites open in ' . $bar->{opens_in_days} . ' day' . ($bar->{opens_in_days} == 1 ? '' : 's') if defined $bar->{opens_in_days};
    return 'Next invite in ' . $bar->{next_free_in_days} . ' day' . ($bar->{next_free_in_days} == 1 ? '' : 's') if !$n && defined $bar->{next_free_in_days} && ($bar->{standing} // 'good') eq 'good';
    return $n ? 'Invites are paused' : 'No invites left';
}

sub send_invite ($c) {
    $c->res->headers->cache_control('no-store');
    my $json = $c->wants_json;
    $c->cors;
    my $fail = sub ($status, $msg) {
        return $c->render(json => { error => $msg }, status => $status) if $json;
        $c->stash(title_text => 'Invite not sent', message => $msg, ok => 0, back => $c->_safe_next($c->param('back')));
        return $c->render('invite_result', status => $status);
    };
    # from a page of the realm (on top of the SameSite cookie)
    my $src = $c->req->headers->origin // $c->req->headers->referrer // '';
    my ($host) = $src =~ m{^https?://([^/:]+)} ? lc $1 : ('');
    my $bd = $c->app->base_domain;
    return $fail->(403, "This request did not come from a page of $bd.") unless length $host && ($host eq $bd || $host =~ /\.\Q$bd\E$/ || $host eq lc($c->req->url->to_abs->host // ''));
    my $s = $c->current;
    return $fail->(401, 'Sign in first.') unless $s && !$s->{enrol_only};
    return $fail->(403, Hearth::App::READ_ONLY_TOKEN) if Hearth::App::token_may_only_read($c, $s);
    my $st = $c->standing_store or return $fail->(503, 'Invites are not set up on this realm yet.');
    return $fail->(503, 'Invites are not set up on this realm yet.') unless $st->table_ok;
    my $address = $c->param('address') // '';
    my $r = eval { $st->send_invite($s->{account_id}, $address, via => 'page') };
    return $fail->(ref $@ eq 'HASH' ? $@->{status} // 400 : 500, Hearth::Identity::Standing::error_text($@)) unless $r;
    my $bar = $st->invite_bar($s->{account_id});
    my $said = $r->{mailed} ? "Invite sent to $r->{address}." : "The invite to $r->{address} is made, but the mail could not go out: copy the link from the account page's Invites block and send it yourself.";
    $said .= ' ' . box_words($bar) . '.';
    return $c->render(json => { ok => \1, said => $said, address => $r->{address}, invite_id => $r->{invite_id}, mailed => ($r->{mailed} ? \1 : \0), left => $bar->{left} // 0, open => ($bar->{open} ? \1 : \0), words => box_words($bar) }) if $json;
    $c->stash(title_text => 'Invite sent', message => $said, ok => 1, back => $c->_safe_next($c->param('back')));
    return $c->render('invite_result');
}

sub invite_form ($c, %o) {
    $c->res->headers->cache_control('no-store');
    my $st = $c->standing_store;
    my $inv = ($st && $st->table_ok) ? eval { $st->invite_by_token($c->param('token')) } : undef;
    return $c->render('invite_gone', status => 404) unless $inv && ($inv->{inviter_status} // '') eq 'active' && ($inv->{inviter_standing} // '') ne 'banned';
    $c->stash(inv => $inv, error => $o{error}, name => $o{name} // '', display_name => $o{display_name} // '');
    return $c->render('invite_accept', status => $o{status} // 200);
}

sub invite_accept ($c) {
    my $st = $c->standing_store or return $c->render('invite_gone', status => 404);
    my ($name, $dn, $pw, $pw2) = map { $c->param($_) // '' } qw(name display_name password password2);
    $name = lc($name =~ s/^\s+|\s+$//gr); $name =~ s/@.*$//;
    $dn =~ s/^\s+|\s+$//g;
    my %back = (name => $name, display_name => $dn, status => 400);
    return $c->invite_form(%back, error => 'The password must be at least 10 characters.') if length $pw < 10;
    if (defined(my $why = Hearth::Identity::Password::weak_words($pw, email => "$name\@" . $c->app->base_domain, name => $dn, realm => $c->app->base_domain))) { return $c->invite_form(%back, error => $why) }
    return $c->invite_form(%back, error => 'The two passwords differ.') if $pw ne $pw2;
    return $c->invite_form(%back, error => 'The display name is up to 100 characters.') if length $dn > 100;
    my $id = eval { $st->accept_invite($c->param('token'), name => $name, display_name => $dn, password_hash => Hearth::Identity::Password::hash($pw), client => $c->tx->remote_address) };
    unless ($id) {
        my $e = $@;
        return $c->render('invite_gone', status => 404) if ref $e eq 'HASH' && ($e->{status} // 0) =~ /^(?:404|410)$/;
        return $c->invite_form(%back, status => (ref $e eq 'HASH' ? $e->{status} : 500), error => Hearth::Identity::Standing::error_text($e));
    }
    my $a = $c->app->store->find("$name\@" . $c->app->base_domain) or return $c->redirect_to('/login');
    $c->flash(notice => "Welcome, $a->{email}! Your mailbox, drive, notes and calendar are ready: the apps are in the launcher at the top right.");
    return $c->start_session($a, '/account');
}

sub invite_revoke ($c) {
    my $s = $c->current;
    my $st = $c->standing_store;
    my $n = $st ? eval { $st->revoke_invite($s->{account_id}, $c->param('invite_id'), via => 'page') } : 0;
    $c->flash($n ? (notice => 'The invite is withdrawn: its link does not work any more, and you have the invite back.') : (error => 'That invite was not out any more: nothing to withdraw.'));
    return $c->redirect_to('/account#invites');
}

# the page a banned or limited account sees; a banned one is sent here from every page
sub standing_page ($c, %o) {
    $c->res->headers->cache_control('no-store');
    my $s = $c->current or return $c->redirect_to('/login?next=/standing');
    my $st = $c->standing_store;
    my $sum = ($st && $st->table_ok) ? eval { $st->summary($s->{account_id}) } : undef;
    return $c->redirect_to('/account#standing') unless $sum && $sum->{standing} ne 'good';
    $c->stash(s => $s, sum => $sum, notice => $o{notice} // $c->flash('notice'), error => $o{error} // $c->flash('error'), written => $o{text} // '');   # (never `text`: that stash key is the renderer's)
    return $c->render('standing_page', status => $o{status} // 200);
}
sub standing_write ($c) {
    my $s = $c->current or return $c->redirect_to('/login?next=/standing');
    my $st = $c->standing_store or return $c->redirect_to('/standing');
    my $text = $c->param('text') // '';
    my $ok = eval { $st->write_to_admins($s->{account_id}, $text); 1 };
    return $c->standing_page(error => Hearth::Identity::Standing::error_text($@), text => $text, status => (ref $@ eq 'HASH' ? $@->{status} : 500)) unless $ok;
    $c->flash(notice => 'Sent. An administrator reads it and answers ' . ($st->account($s->{account_id})->{recovery_email} ? 'at your recovery address.' : 'as soon as they can.'));
    return $c->redirect_to('/standing');
}

# POST /admin/accounts/standing: email, standing=limited|banned|good, reason, abuse -- Limit, Ban, Reinstate (the admin page)
sub admin_standing ($c) {
    my $s = $c->current;
    my $a = Hearth::Login::App::Controller::Main::_admin_target($c, $c->param('email')) or return $c->admin_accounts(error => 'No such account.');
    my $to = $c->param('standing') // '';
    return $c->admin_account_page($a, error => 'standing must be limited, banned or good.') unless $to =~ /^(?:limited|banned|good)$/;
    return $c->admin_account_page($a, error => 'You cannot limit or ban your own account.') if $a->{account_id} == $s->{account_id} && $to ne 'good';
    my $st = $c->standing_store or return $c->admin_account_page($a, error => 'The standing tables are not in the database yet (identity 015).');
    my $r = eval { $st->set_standing($a->{account_id}, $to, reason => ($c->param('reason') // ''), abuse => ($to eq 'good' ? 0 : ($c->param('abuse') ? 1 : 0)), by => { account_id => $s->{account_id}, email => $s->{email} }, via => 'page') }
        or return $c->admin_account_page($a, error => Hearth::Identity::Standing::error_text($@));
    my $tree = @{ $r->{penalties} } ? ' ' . scalar(@{ $r->{penalties} }) . ' account' . (@{ $r->{penalties} } == 1 ? '' : 's') . ' above it in the invite tree lost points and were told.'
             : @{ $r->{restored} } ? ' ' . scalar(@{ $r->{restored} }) . ' account' . (@{ $r->{restored} } == 1 ? '' : 's') . ' above it got their points back and were told.' : '';
    my %said = (limited => 'is limited: mail out capped, its shared links paused, no invites.', banned => 'is banned: no mail in, none out but to the administrators, links off; a sign-in shows why.', good => 'is in good standing again.');
    $c->flash(notice => "$a->{email} $said{$to}$tree");
    return $c->redirect_to(Hearth::Login::App::Controller::Main::account_url($a) . '#standing');
}

# POST /admin/accounts/invites: email, left=N (the invites per window; 0 = unlimited; empty = the realm's) and days=D (the
# account's own window; empty or 0 = the realm's), or default=1 (both the realm's again)
sub admin_invites ($c) {
    my $s = $c->current;
    my $a = Hearth::Login::App::Controller::Main::_admin_target($c, $c->param('email')) or return $c->admin_accounts(error => 'No such account.');
    my $st = $c->standing_store or return $c->admin_account_page($a, error => 'The invite tables are not in the database yet (identity 015).');
    my $by = { account_id => $s->{account_id}, email => $s->{email} };
    my $r = eval {
        $c->param('default') ? $st->set_invite_allowance($a->{account_id}, undef, by => $by, via => 'page')
                             : $st->set_invite_limit($a->{account_id}, limit => ($c->param('left') // ''), (defined $c->param('days') ? (days => $c->param('days')) : ()), by => $by, via => 'page');
    } or return $c->admin_account_page($a, error => Hearth::Identity::Standing::error_text($@));
    my $i = $r->{state};
    my $back = !defined $r->{to} && !defined $r->{to_days};
    $c->flash(notice => "$a->{email}: " . ($back ? 'invites by the realm\'s numbers again, ' : '') . Hearth::Identity::Standing::allowance_words($i) . '.');
    return $c->redirect_to(Hearth::Login::App::Controller::Main::account_url($a) . '#invites');
}

# POST /admin/invites/settings: limit=N (the invites per window for everyone), days=D (the window) -- empty = the
# config's (features.login.invites.quota / window_days); the admin page's Limits
sub admin_invite_settings ($c) {
    my $s = $c->current;
    my $st = $c->standing_store or do { $c->flash(error => 'The invite tables are not in the database yet (identity 015).'); return $c->redirect_to('/admin/limits#invites') };
    my $r = eval { $st->set_invite_settings(quota => ($c->param('limit') // ''), window_days => ($c->param('days') // ''), by => { account_id => $s->{account_id}, email => $s->{email} }, via => 'page') };
    if ($r) { $c->flash(notice => "Every account: at most $r->{quota} invite" . ($r->{quota} == 1 ? '' : 's') . " in any $r->{window_days} days (plus what a score earns; an account's own numbers stay).") }
    else { $c->flash(error => Hearth::Identity::Standing::error_text($@)) }
    return $c->redirect_to('/admin/limits#invites');
}

sub sends_said ($r) { return Hearth::Identity::Standing::sends_said($r) }
# POST /admin/limits/sends: per_day=N (0..100000) or default=1 -- the realm's number of recipients a day for a limited
# account (identity 020); the admin page's Limits
sub admin_send_settings ($c) {
    my $s = $c->current;
    my $st = $c->standing_store or do { $c->flash(error => 'The standing tables are not in the database yet (identity 015).'); return $c->redirect_to('/admin/limits#sends') };
    my $r = eval { $st->set_send_settings($c->param('default') ? undef : ($c->param('per_day') // ''), by => { account_id => $s->{account_id}, email => $s->{email} }, via => 'page') };
    if ($r) { $c->flash(notice => sends_said($r)) }
    else { $c->flash(error => Hearth::Identity::Standing::error_text($@)) }
    return $c->redirect_to('/admin/limits#sends');
}

# POST /admin/accounts/send-limit: email, and per_day=N (0..100000; empty = the realm's), or unlimited=1 (no limit even
# while limited), or default=1 -- the account page's "Mail out per day while limited"
sub admin_send_limit ($c) {
    my $s = $c->current;
    my $a = Hearth::Login::App::Controller::Main::_admin_target($c, $c->param('email')) or return $c->admin_accounts(error => 'No such account.');
    my $st = $c->standing_store or return $c->admin_account_page($a, error => 'The standing tables are not in the database yet (identity 015).');
    my $by = { account_id => $s->{account_id}, email => $s->{email} };
    my $r = eval { $st->set_send_limit($a->{account_id}, ($c->param('default') ? () : $c->param('unlimited') ? (unlimited => 1) : (per_day => ($c->param('per_day') // ''))), by => $by, via => 'page') }
        or return $c->admin_account_page($a, error => Hearth::Identity::Standing::error_text($@));
    $c->flash(notice => "$a->{email}: mail out " . Hearth::Identity::Standing::send_words($r->{state}) . '.');
    return $c->redirect_to(Hearth::Login::App::Controller::Main::account_url($a) . '#sends');
}

1;

__DATA__

@@ admin_standing.html.ep
%# the admin's view of one account's standing: the state, the score, the tree, the history, and Limit / Ban / Reinstate with a reason
% my $v = stash('standing_view');
% my $sw = { good => 'Good standing', limited => 'Limited', banned => 'Banned' }->{ $v->{standing} } // $v->{standing};
<section class="panel" id="standing"><div class="panel__head"><h2 class="panel__title">Standing</h2></div><div class="panel__body">
<dl class="kv">
  <dt>Standing</dt><dd><span class="status status--<%= $v->{standing} eq 'good' ? 'active' : $v->{standing} eq 'limited' ? 'disabled' : 'deleted' %>"><%= $sw %></span><%= $v->{standing_at} && $v->{standing} ne 'good' ? ' since ' . when_text($v->{standing_at}) : '' %><%= defined $v->{standing_reason} ? " -- $v->{standing_reason}" : '' %></dd>
  <dt>Score</dt><dd><%= $v->{score} %></dd>
  <dt>Invited by</dt><dd><%= $v->{invited_by} // 'nobody (an operator made it)' %></dd>
  <dt>Its invites</dt><dd><%= $v->{invited} %> joined; <%= $v->{tree} %> account<%= $v->{tree} == 1 ? '' : 's' %> in its tree below</dd>
  <dt>Times</dt><dd>limited <%= $v->{counts}{limited} %>, banned <%= $v->{counts}{banned} %>, reinstated <%= $v->{counts}{reinstated} %></dd>
</dl>
% if (@{ $v->{history} }) {
<div class="table-wrap" style="margin-top:var(--space-4)"><table class="table table--compact"><thead><tr><th>When</th><th>What</th><th>By</th><th>Why</th></tr></thead><tbody>
%   for my $h (@{ $v->{history} }) {
  <tr><td><%= when_text($h->{at}) %></td><td><%= { limit => 'limited', ban => 'banned', reinstate => 'reinstated', 'auto-limit' => 'limited by its score', review => 'review asked' }->{ $h->{action} } // $h->{action} %><%= $h->{abuse} && $h->{action} =~ /^(?:limit|ban)$/ ? ' (abuse)' : '' %></td><td><%= $h->{by_email} %></td><td><%= $h->{reason} %></td></tr>
%   }
</tbody></table></div>
% }
% unless ($me) {
<div class="form-actions" style="flex-wrap:wrap;align-items:flex-start;margin-top:var(--space-4)">
%   for my $to (grep { $_ ne $v->{standing} } qw(limited banned good)) {
%     my $label = { limited => 'Limit', banned => 'Ban', good => 'Reinstate' }->{$to};
<form method="post" action="/admin/accounts/standing" class="panel" style="flex:1 1 18rem"><div class="panel__body">
  <input type="hidden" name="email" value="<%= $a->{email} %>"><input type="hidden" name="standing" value="<%= $to %>">
  <p><strong><%= $label %></strong>: <%= $to eq 'limited' ? 'mail still comes in; ' . $v->{out_words} . ', its shared links pause, no invites.' : $to eq 'banned' ? 'no mail in, none out but to ' . $v->{whathappened} . ', every link off; a sign-in shows why.' : 'good standing again; the points its limit or ban took from the accounts above it come back.' %></p>
  <div class="form-row"><label class="form-label" for="reason-<%= $to %>">Why <small>(kept, and told to the account)</small></label><input class="form-input" id="reason-<%= $to %>" name="reason" required maxlength="500"></div>
%     if ($to ne 'good') {
  <label class="check"><input type="checkbox" name="abuse" value="1" checked> <span>For abuse: the accounts above it in the invite tree lose points</span></label>
%     }
  <div class="form-actions"><button type="submit" class="btn <%= $to eq 'good' ? 'btn-primary' : 'btn-danger' %>" onclick="return confirm('<%= $label %> <%= $a->{email} %>?')"><%= $label %></button></div>
</div></form>
%   }
</div>
% }
</div></section>

@@ admin_invites.html.ep
%# the admin's view of one account's invites: used in the window, left (or unlimited), the realm's numbers, the wait;
%# its own count per window and its own window (each empty = the realm's), or both back to the realm's
% my $v = stash('standing_view'); my $i = $v->{invites};
% my $perk = ($i->{default_quota} // 0) - ($i->{suite_quota} // 0);
% my $dw = sub { my $d = shift // 0; "$d day" . ($d == 1 ? '' : 's') };
<section class="panel" id="invites"><div class="panel__head"><h2 class="panel__title">Invites</h2></div><div class="panel__body">
<dl class="kv">
  <dt>Used</dt><dd><%= $i->{used} %> sent in the last <%= $dw->($i->{window_days}) %>, out or accepted</dd>
  <dt>Left</dt><dd><%= $i->{unlimited} ? 'unlimited' : "$i->{left} of $i->{quota} per " . $dw->($i->{window_days}) %><%= defined $i->{next_free_in_days} ? ' -- the next frees up in ' . $dw->($i->{next_free_in_days}) : '' %><%= (defined $i->{own} || defined $i->{own_window_days}) ? ' -- set by an administrator' : ' -- by the realm\'s numbers' %></dd>
  <dt>By default</dt><dd><%= $i->{default_quota} %> per <%= $dw->($i->{default_window_days}) %> (the realm's <%= $i->{suite_quota} %><%= $perk > 0 ? ", plus $perk for its score of " . (0 + sprintf('%.2f', $i->{score} // 0)) : '' %>; <a href="/admin/limits#invites">change it for everyone</a>)</dd>
  <dt>The wait</dt><dd><%= $i->{admin} ? 'none: an administrator never waits' : $i->{wait_days_left} ? "$i->{wait_days_left} day" . ($i->{wait_days_left} == 1 ? '' : 's') . " to go (a new account waits $i->{wait_days} days)" : "over (a new account waits $i->{wait_days} days)" %></dd>
  <dt>Now</dt><dd><%= $i->{open} ? 'may invite' : ($i->{reason} // 'may not invite') %></dd>
</dl>
<form method="post" action="/admin/accounts/invites" class="form-actions" style="flex-wrap:wrap;align-items:flex-end;margin-top:var(--space-4)">
  <input type="hidden" name="email" value="<%= $a->{email} %>">
  <div class="form-row" style="margin:0"><label class="form-label" for="invites-left">Invites <small>(0 = unlimited; empty = the realm's)</small></label><input class="form-input" id="invites-left" name="left" type="number" min="0" max="100000" step="1" inputmode="numeric" value="<%= !defined $i->{own} ? '' : $i->{unlimited} ? 0 : $i->{own} %>" placeholder="<%= $i->{default_quota} %>" style="max-width:8rem"></div>
% if ($v->{window_ok}) {
  <div class="form-row" style="margin:0"><label class="form-label" for="invites-days">In any this many days <small>(empty = the realm's)</small></label><input class="form-input" id="invites-days" name="days" type="number" min="0" max="3650" step="1" inputmode="numeric" value="<%= $i->{own_window_days} // '' %>" placeholder="<%= $i->{default_window_days} %>" style="max-width:8rem"></div>
% }
  <button type="submit" class="btn btn-primary">Set</button>
% if (defined $i->{own} || defined $i->{own_window_days}) {
  <button type="submit" name="default" value="1" class="btn btn-ghost" formnovalidate>Back to the default</button>
% }
</form>
<p class="form-hint">An account may send at most that many invites in any that many days: an invite counts from the day it was sent, and one that runs out unused or is withdrawn gives its place back.</p>
</div></section>

@@ admin_sends.html.ep
%# the admin's view of one account's mail out (identity 020): no limit in good standing; while limited its own number,
%# the realm's, or no limit even while limited -- each audited (send.limit)
% my $v = stash('standing_view'); my $m = $v->{sends};
<section class="panel" id="sends"><div class="panel__head"><h2 class="panel__title">Mail out per day while limited</h2></div><div class="panel__body">
<p>In good standing this account sends as much mail as it likes: there is no limit. The number here applies only while it is <strong>limited</strong>.</p>
<dl class="kv">
  <dt>Now</dt><dd><%= $m->{standing} eq 'limited' ? ($m->{unlimited} ? 'limited, but no limit on mail out (set by an administrator)' : !$m->{per_day} ? 'limited: nothing goes out (but to ' . $v->{whathappened} . ')' : "limited: $m->{sent_today} of $m->{per_day} recipients today") : $m->{standing} eq 'banned' ? 'banned: nothing goes out but to ' . $v->{whathappened} : 'good standing: no limit' %></dd>
  <dt>While limited</dt><dd><%= $m->{unlimited} ? 'no limit (set by an administrator)' : (!$m->{per_day} ? 'nothing goes out' : "at most $m->{per_day} recipient" . ($m->{per_day} == 1 ? '' : 's') . ' a day') . ($m->{custom} ? ' -- its own number' : ' -- the realm\'s number') %> (the realm's: <%= $m->{suite} %>; <a href="/admin/limits#sends">change it for everyone</a>)</dd>
</dl>
% if ($m->{editable}) {
<form method="post" action="/admin/accounts/send-limit" class="form-actions" style="flex-wrap:wrap;align-items:flex-end;margin-top:var(--space-4)">
  <input type="hidden" name="email" value="<%= $a->{email} %>">
  <div class="form-row" style="margin:0"><label class="form-label" for="sends-n">Recipients a day <small>(empty = the realm's; 0 = nothing goes out)</small></label><input class="form-input" id="sends-n" name="per_day" type="number" min="0" max="100000" step="1" inputmode="numeric" value="<%= (defined $m->{own} && !$m->{unlimited}) ? $m->{own} : '' %>" placeholder="<%= $m->{suite} %>" style="max-width:8rem"></div>
  <label class="check"><input type="checkbox" name="unlimited" value="1"<%== $m->{unlimited} ? ' checked' : '' %>> <span>No limit even while limited</span></label>
  <button type="submit" class="btn btn-primary">Set</button>
%   if (defined $m->{own}) {
  <button type="submit" name="default" value="1" class="btn btn-ghost" formnovalidate>Back to the realm's number</button>
%   }
</form>
<p class="form-hint">Counted per recipient, per day, when the mail is handed in. Mail to <%= $v->{whathappened} %> always goes.</p>
% } else {
<p class="form-hint">To change it here, the database needs identity 020: <code>sudo hearth apply</code> on an identity node.</p>
% }
</div></section>

@@ invite_result.html.ep
% layout 'hearth', title => $title_text;
<div class="narrow">
<h1><%= $title_text %></h1>
<p class="banner <%= $ok ? 'banner--ok notice' : 'banner--error error' %>"><%= $message %></p>
<p><a class="btn btn-primary" href="<%= $back %>">Back</a></p>
</div>

@@ invite_gone.html.ep
% layout 'hearth', title => 'Invite';
<div class="narrow">
<h1>This invite link does not work</h1>
<p class="lead">It was used already, withdrawn by the person who sent it, or it is older than its time. Ask them for a new one.</p>
<p><a class="btn btn-ghost" href="/login">Sign in</a></p>
</div>

@@ invite_accept.html.ep
% layout 'hearth', title => 'You are invited';
% my $bd = app->base_domain;
% my $who = (defined $inv->{inviter_name} && length $inv->{inviter_name}) ? "$inv->{inviter_name} ($inv->{inviter_email})" : $inv->{inviter_email};
<div class="narrow">
<h1>Join <%= $bd %></h1>
<p class="lead"><%= $who %> invited you. Choose your address here and a password: you get a mailbox, a drive, notes and a calendar of your own.</p>
% if ($error) {
<p class="banner banner--error error"><%= $error %></p>
% }
<form method="post" action="/invite/<%= param('token') %>" class="panel"><div class="panel__body">
  <div class="form-row"><label class="form-label" for="name">Your address</label>
  <div class="form-inline"><input class="form-input" id="name" name="name" required autofocus autocomplete="username" pattern="[A-Za-z0-9][A-Za-z0-9-]{1,31}" value="<%= $name %>" style="max-width:14rem"> <span>@<%= $bd %></span></div>
  <p class="form-hint">2 to 32 letters, digits or hyphens. Every address at <em>yourname.<%= $bd %></em> is yours too, for the shops and sites you give an address to.</p></div>
  <div class="form-row"><label class="form-label" for="display_name">Your name <small>(shown beside your address; may stay empty)</small></label>
  <input class="form-input" id="display_name" name="display_name" maxlength="100" value="<%= $display_name %>"></div>
  <div class="form-row"><label class="form-label" for="password">Password <small>(10 characters or more)</small></label>
  <input class="form-input" id="password" name="password" type="password" autocomplete="new-password" required minlength="10"></div>
  <div class="form-row"><label class="form-label" for="password2">Password, again</label>
  <input class="form-input" id="password2" name="password2" type="password" autocomplete="new-password" required minlength="10"></div>
  <p class="form-hint"><%= $inv->{address} %> becomes your recovery address: a forgotten-password link goes there.</p>
  <div class="form-actions"><button type="submit" class="btn btn-primary">Make my account</button></div>
</div></form>
</div>

@@ standing_page.html.ep
% layout 'hearth', title => 'Your account', app_name => 'Account', menu_email => ($sum->{standing} eq 'banned' ? '' : $s->{email});
% my $r = $sum->{rules};
<div class="narrow" style="max-width:40rem">
% if ($sum->{standing} eq 'banned') {
<h1>This account is banned</h1>
<p class="lead"><strong><%= $s->{email} %></strong> was banned<%= $sum->{standing_at} ? ' on ' . substr("$sum->{standing_at}", 0, 10) : '' %>.</p>
% } else {
<h1>Your account is limited</h1>
<p class="lead"><strong><%= $s->{email} %></strong> is limited<%= $sum->{standing_at} ? ' since ' . substr("$sum->{standing_at}", 0, 10) : '' %>.</p>
% }
% if ($error) {
<p class="banner banner--error error"><%= $error %></p>
% }
% if ($notice) {
<p class="banner banner--ok notice"><%= $notice %></p>
% }
<div class="panel"><div class="panel__body">
<p><strong>Why:</strong> <%= $sum->{standing_reason} // 'no reason was written down' %></p>
% if ($sum->{standing} eq 'banned') {
<p>No mail reaches this account and none goes out, its shared links are off, and the apps do not open. Everything it holds is kept.</p>
% } else {
<p>Mail still comes in. <%= ucfirst($sum->{out_words}) %>, the links you shared from the drive and the notes are paused, and you cannot invite anyone while it lasts (and for <%= $r->{invite_block_days} %> days after).</p>
<p>Your score: <strong><%= $sum->{score} %></strong>. <a href="/account#standing">Your account page</a> lists every change.</p>
% }
<p>If you think this is a mistake, or want to tell your side, write to the administrators here (or mail <%= $sum->{whathappened} %> from another address).</p>
</div></div>
<form method="post" action="/standing/write" class="panel"><div class="panel__body">
  <div class="form-row"><label class="form-label" for="text">To the administrators</label>
  <textarea class="form-textarea" id="text" name="text" rows="6" maxlength="5000" required><%= $written %></textarea>
  <p class="form-hint">They answer at your recovery address when you have one.</p></div>
  <div class="form-actions"><button type="submit" class="btn btn-primary">Send</button><a class="btn btn-ghost" href="/logout">Sign out</a></div>
</div></form>
</div>

@@ account_standing.html.ep
%# the account page's Standing block: the score, its changes, what each band unlocks
% my $fmtp = sub { my $x = sprintf('%.2f', $_[0]); $x =~ s/\.?0+$//; $x = '+' . $x if $_[0] > 0; $x };
<details class="panel block" id="standing"<%== $sum->{standing} ne 'good' || @{ $sum->{changes} } <= 8 ? ' open' : '' %>>
<summary><h2 class="panel__title">Standing <small>(score <%= $sum->{score} %>)</small></h2><span class="more"><span class="when-closed">Show</span><span class="when-open">Hide</span></span></summary>
<div class="panel__body">
% if ($sum->{standing} eq 'limited') {
<p class="banner banner--warn">Your account is limited: <%= $sum->{standing_reason} // '' %> <a href="/standing">What it means</a>.</p>
% }
<p>Your score is <strong><%= $sum->{score} %></strong>. It grows a little every day your account is in good standing (up to <%= $sum->{rules}{day_step} * $sum->{rules}{streak_cap} %> a day after <%= $sum->{rules}{streak_cap} %> days in a row), and it goes down only when someone you invited -- or someone further down the line of invites that started with you -- is limited or banned for abuse. Points lost that way come back by themselves over <%= $sum->{rules}{heal_days} %> days, and at once if that account is reinstated; you never lose more than <%= $sum->{rules}{loss_cap} %> in <%= $sum->{rules}{loss_cap_days} %> days. Below 0 your own account becomes limited.</p>
<h3>What a score unlocks</h3>
<ul class="sessions">
% for my $b (@{ $sum->{bands} }) {
  <li><strong><%= defined $b->{from} ? ($b->{from} . (defined $b->{to} ? " to $b->{to}" : ' and up')) : 'Below 0' %>:</strong> <%= $b->{words} =~ s/^Below 0: //r %></li>
% }
</ul>
<h3>Changes</h3>
% if (@{ $sum->{changes} }) {
<div class="table-wrap"><table class="table table--compact"><thead><tr><th>When</th><th>What</th><th class="num">Points</th><th class="num">Counts now</th></tr></thead><tbody>
% for my $e (grep { $_->{kind} ne 'good-day' || $_->{streak} == 1 || $_->{at} > time - 7 * 86400 } @{ $sum->{changes} }) {
  <tr><td><%= substr($e->{day} // '', 0, 10) %></td><td><%= $e->{words} %><%= $e->{undone} ? ' (given back)' : '' %></td><td class="num"><%= $fmtp->($e->{points}) %></td><td class="num"><%= $e->{kind} eq 'restore' ? '' : $fmtp->($e->{now}) %></td></tr>
% }
</tbody></table></div>
<p class="form-hint">Good days older than a week are summed into the score and not listed one by one.</p>
% } else {
<p><small>No changes yet: the first good day is counted tomorrow.</small></p>
% }
</div></details>

@@ account_invites.html.ep
%# the account page's Invites block: what is left, when it opens, every invite sent with its state, Withdraw
% my $iv = $sum->{invites};
<details class="panel block" id="invites" open>
<summary><h2 class="panel__title">Invites <small>(<%= $iv->{unlimited} ? 'unlimited' : "$iv->{left} left" %>)</small></h2><span class="more"><span class="when-closed">Show</span><span class="when-open">Hide</span></span></summary>
<div class="panel__body">
<p>Invite someone with the box at the top of every page: they get a mail with a link to make an account here. <% if ($iv->{unlimited}) { %>Your invites are <strong>unlimited</strong><% } else { %>You have <strong><%= $iv->{left} %></strong> of <%= $iv->{quota} %> left: you may send <%= $iv->{quota} %> in any <%= $iv->{window_days} // 30 %> days<% } %><%= $iv->{open} ? '.' : ' -- ' . lcfirst($iv->{reason} // '') %> An invite counts from the day you sent it; one that runs out or that you withdraw gives its place back. What the people you invite do counts toward your score (above).</p>
% if (@$invite_rows) {
<div class="rows">
% for my $i (@$invite_rows) {
%   my $state = $i->{status} eq 'accepted' ? 'joined as ' . ($i->{account} // 'an account since removed') . ' on ' . substr("$i->{accepted_at}", 0, 10) : $i->{status} eq 'sent' ? 'sent ' . substr("$i->{created_at}", 0, 10) . ', the link works until ' . substr("$i->{expires_at}", 0, 10) : $i->{status} eq 'expired' ? 'ran out unused' : 'withdrawn';
  <div class="item"><div class="who"><span class="addr"><%= $i->{address} %></span><small><%= $state %></small></div>
%   if ($i->{status} eq 'sent') {
  <div class="acts"><form method="post" action="/account/invites/revoke"><button type="submit" name="invite_id" value="<%= $i->{invite_id} %>" class="btn btn-sm btn-ghost">Withdraw</button></form></div>
%   }
  </div>
% }
</div>
% } else {
<p><small>None sent yet.</small></p>
% }
</div></details>
