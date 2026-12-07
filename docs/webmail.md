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

## Verbs

```
sudo hearth webmail status     answering behind nginx? which PHP
hearth webmail url             http://webmail.<base_domain>/
```
