<?php
/**
 * Copy this file to `config.php` on your GoDaddy server and fill in your private credentials.
 * NEVER commit `config.php` to Git.
 */

return [
    // GoDaddy MySQL database settings (from cPanel -> MySQL Databases)
    'db_host' => 'localhost',
    'db_name' => 'your_godaddy_db_name',
    'db_user' => 'your_godaddy_db_user',
    'db_pass' => 'your_godaddy_db_password',

    // Long random secret used to sign admin session tokens (change to a unique 64-char string)
    'jwt_secret' => 'REPLACE_WITH_A_RANDOM_64_CHARACTER_SECRET_STRING',
    'token_ttl_seconds' => 60 * 60 * 12, // 12 hours

    // Primary admin login (generate hash via: node scripts/hash-password.mjs)
    'admin_email' => 'admin@northstarhomes.in',
    'admin_password_hash' => 'REPLACE_WITH_HASH_FROM_HASH_PASSWORD_SCRIPT',

    // Public URL where this `api/` folder is hosted (no trailing slash).
    // Leave empty '' to auto-detect from incoming request host.
    'base_url' => '',

    // Allowed frontend origins for CORS (update with your Netlify & domain URLs)
    'allowed_origins' => [
        'http://localhost:5173',
        'http://127.0.0.1:5173',
        'https://northstarhomes.in',
        'https://www.northstarhomes.in',
    ],

    // Maximum image upload size (10 MB)
    'max_upload_bytes' => 10 * 1024 * 1024,

    // Email delivery for Careers & Contact Us forms:
    //   'php_mail' (default) -> Built-in GoDaddy PHP mail() (works with zero API keys)
    //   'brevo'              -> Brevo HTTPS API (port 443; set brevo_api_key below)
    'mail_driver' => 'php_mail',
    'mail_from_email' => 'noreply@northstarhomes.in',
    'mail_from_name' => 'Northstar Homes',
    'brevo_api_key' => '',

    // Optional Project Detail enquiry recipient (used if you enable email sending on #project/<slug>)
    'project_enquiry_to' => '',
    'project_enquiry_cc' => '',

    // Optional testing override: when set to your personal email during testing,
    // all form emails redirect here (with a banner showing intended To/CC) and skip company inboxes.
    // Leave '' empty in production!
    'test_override_to' => '',
];
