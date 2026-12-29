<?php

/**
 * Custom Roundcube configuration for Docker Mailserver (DMS) integration.
 * Mounted at /var/roundcube/config/dms-custom.inc.php
 */

// Branding & Security
$config['product_name'] = getenv('ROUNDCUBE_PRODUCT_NAME') ?: 'Webmail';
$desKey = getenv('ROUNDCUBE_DES_KEY');
if (!empty($desKey)) {
    $config['des_key'] = $desKey;
}

// Trust reverse proxy headers from 1Panel OpenResty / Caddy
$config['use_https'] = true;

// Internal Docker network TLS options (cert CN is public DMS_FQDN, internal hostname is 'mailserver')
$internalTlsOptions = [
    'ssl' => [
        'verify_peer' => false,
        'verify_peer_name' => false,
        'allow_self_signed' => true,
    ],
];

// Explicit Roundcube 1.6+ IMAP & SMTP host configuration (implicit TLS on 993 is most reliable in PHP)
$imapHost = getenv('ROUNDCUBEMAIL_DEFAULT_HOST') ?: 'ssl://mailserver';
$imapPort = getenv('ROUNDCUBEMAIL_DEFAULT_PORT') ?: '993';
$config['imap_host'] = $imapHost . ':' . $imapPort;
$config['imap_conn_options'] = $internalTlsOptions;

$smtpHost = getenv('ROUNDCUBEMAIL_SMTP_SERVER') ?: 'tls://mailserver';
$smtpPort = getenv('ROUNDCUBEMAIL_SMTP_PORT') ?: '587';
$config['smtp_host'] = $smtpHost . ':' . $smtpPort;
$config['smtp_conn_options'] = $internalTlsOptions;

// ManageSieve plugin (Vacation Auto-Responder & Server-Side Filters on DMS port 4190)
$config['managesieve_host'] = 'tls://mailserver';
$config['managesieve_port'] = 4190;
$config['managesieve_auth_type'] = null;
$config['managesieve_usetls'] = true;
$config['managesieve_conn_options'] = $internalTlsOptions;
$config['managesieve_vacation'] = 1;
$config['managesieve_forward'] = 1;

// MarkAsJunk plugin (moves mail to/from Junk; Dovecot IMAPSieve trains Rspamd via DMS_RSPAMD_LEARN=1)
$config['markasjunk_learning_driver'] = null;
$config['markasjunk_read_spam'] = true;
$config['markasjunk_unread_ham'] = false;

// Special-use folders matching DMS Dovecot defaults
$config['create_default_folders'] = true;
$config['drafts_mbox'] = 'Drafts';
$config['junk_mbox'] = 'Junk';
$config['sent_mbox'] = 'Sent';
$config['trash_mbox'] = 'Trash';

// Password plugin (calls Mail Control API over internal Docker network)
$config['password_minimum_length'] = 8;
$config['password_confirm_current'] = true;
$config['password_require_nonalpha'] = false;
$config['password_driver'] = 'httpapi';
$config['password_httpapi_url'] = 'http://api:8080/api/v1/mailboxes/%u/password';
$config['password_httpapi_method'] = 'PATCH';
$config['password_httpapi_headers'] = [
    'Content-Type: application/json',
    'X-API-Key: ' . (getenv('API_ADMIN_KEY') ?: ''),
];
$config['password_httpapi_body'] = json_encode(['password' => '%p']);
