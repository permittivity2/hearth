# webmail -- Roundcube at webmail.<base_domain>

`hearth enable webmail` (needs `mail` and `web`) installs Roundcube and PHP-FPM and serves Roundcube behind
nginx at `webmail.<base_domain>`. Sign in with an account (the address, or just the part before the @):
Roundcube talks to this machine's Dovecot (IMAP over STARTTLS on 143) and sends through Postfix's
submission port with the same credentials.

```yaml
features:
  webmail:
    enabled: true
    host: webmail          # under base_domain
    title: Mail            # shown in the browser
    password: true         # Settings > Password changes the account's password (through identity)
```

How it is set up:

- Roundcube's packages normally configure a database and a web server through debconf. Hearth answers
  those questions first ("no") and provisions things itself: a `roundcube` role and database on the suite's
  cluster, the schema from the distribution's dbconfig data, `/etc/roundcube/config.inc.php` written in full
  (database DSN, IMAP/SMTP hosts, `des_key` session secret from `/etc/hearth/secrets/webmail.des_key`,
  `username_domain = base_domain`, installer off).
- PHP runs in php-fpm; its unit name carries the PHP version (`php8.5-fpm.service`), which the module
  works out from the distribution before installing, so hearth gates the right unit.
- The nginx site is a PHP site of the web feature: static files from `/var/lib/roundcube/public_html`,
  `.php` through the php-fpm socket, Roundcube's internal directories denied.
- Until the certificates feature, Roundcube accepts the mail feature's self-signed certificate.
- **Settings > Password** changes the account's password where it lives, in the identity schema -- the same
  credential the login service, IMAP and submission check. Roundcube's `password` plugin (package
  `roundcube-plugins`) hashes the new password the way hearth does (SHA-512 crypt, 100000 rounds) and calls
  `identity.set_password(email, hash)`, a function the identity feature ships: it runs as the schema's owner,
  writes the credential and the audit row, and refuses anything but an active account and a real hash. The
  `roundcube` role may execute that function and nothing else in identity (hearth grants it on the node that
  runs the database). The current password is required; at least 10 characters, like the account page.
  `/etc/roundcube/plugins/password/config.inc.php` is hearth's. `password: false` turns it off.

## Verbs

```
sudo hearth webmail status     answering behind nginx? which PHP
hearth webmail url             http://webmail.<base_domain>/
```
