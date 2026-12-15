<?php

// Caddy is the only published route to this container and terminates HTTPS.
$config['use_https'] = true;
$config['session_path'] = getenv('ROUNDCUBEMAIL_REQUEST_PATH') ?: '/';

$tls_options = [
    'ssl' => [
        'verify_peer' => true,
        'verify_peer_name' => true,
    ],
];
if (is_readable('/etc/roundcube/demo-ca.pem')) {
    $tls_options['ssl']['cafile'] = '/etc/roundcube/demo-ca.pem';
}
$config['imap_conn_options'] = $tls_options;
$config['smtp_conn_options'] = $tls_options;
$config['smtp_timeout'] = 15;
$config['imap_timeout'] = 15;
