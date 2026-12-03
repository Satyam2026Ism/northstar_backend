<?php
/**
 * Northstar Homes Gallery CMS API (GoDaddy cPanel PHP 7.4+ / 8.x + MySQL)
 */

declare(strict_types=1);

$configPath = __DIR__ . '/config.php';
if (!file_exists($configPath)) {
    http_response_code(500);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode(['error' => 'Server configuration missing. Copy api/config.example.php to api/config.php.']);
    exit;
}

$config = require $configPath;

// -----------------------------------------------------------------------------
// CORS & JSON Response Helpers
// -----------------------------------------------------------------------------
function send_cors_headers(array $config): void
{
    $origin = $_SERVER['HTTP_ORIGIN'] ?? '';
    $allowedOrigins = $config['allowed_origins'] ?? [];

    if ($origin !== '') {
        $isAllowed = in_array($origin, $allowedOrigins, true);
        if (!$isAllowed) {
            foreach ($allowedOrigins as $pattern) {
                if (strpos($pattern, '*.') !== false) {
                    $regex = '#^' . str_replace('\*\.', '([a-z0-9-]+\.)+', preg_quote($pattern, '#')) . '$#i';
                    if (preg_match($regex, $origin) === 1) {
                        $isAllowed = true;
                        break;
                    }
                }
            }
        }

        if ($isAllowed) {
            header("Access-Control-Allow-Origin: {$origin}");
            header('Vary: Origin');
        }
    }

    header('Access-Control-Allow-Methods: GET, POST, DELETE, OPTIONS');
    header('Access-Control-Allow-Headers: Content-Type, Authorization, X-Auth-Token');
    header('Access-Control-Max-Age: 86400');
}

function json_out(int $status, array $payload): void
{
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode($payload, JSON_UNESCAPED_SLASHES);
    exit;
}

send_cors_headers($config);

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'OPTIONS') {
    http_response_code(204);
    exit;
}

// -----------------------------------------------------------------------------
// Crypto, JWT & Password Helpers
// -----------------------------------------------------------------------------
function base64url_encode(string $data): string
{
    return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
}

function base64url_decode(string $data): string
{
    $remainder = strlen($data) % 4;
    if ($remainder > 0) {
        $data .= str_repeat('=', 4 - $remainder);
    }
    $decoded = base64_decode(strtr($data, '-_', '+/'), true);
    return $decoded === false ? '' : $decoded;
}

function get_jwt_secret(array $config): string
{
    $secret = (string) ($config['jwt_secret'] ?? '');
    if ($secret === '' || strpos($secret, 'REPLACE_WITH_') === 0 || strlen($secret) < 16) {
        json_out(500, ['error' => 'jwt_secret is not configured securely in api/config.php.']);
    }
    return $secret;
}

function create_jwt(array $payload, string $secret, int $ttlSeconds): string
{
    $header = base64url_encode(json_encode(['alg' => 'HS256', 'typ' => 'JWT']));
    $now = time();
    $payload['iat'] = $now;
    $payload['exp'] = $now + $ttlSeconds;
    $body = base64url_encode(json_encode($payload));
    $signature = base64url_encode(hash_hmac('sha256', "{$header}.{$body}", $secret, true));
    return "{$header}.{$body}.{$signature}";
}

function verify_jwt(string $token, string $secret): ?array
{
    $parts = explode('.', $token);
    if (count($parts) !== 3) {
        return null;
    }

    [$headerB64, $bodyB64, $sigB64] = $parts;
    $expectedSig = base64url_encode(hash_hmac('sha256', "{$headerB64}.{$bodyB64}", $secret, true));
    if (!hash_equals($expectedSig, $sigB64)) {
        return null;
    }

    $payloadJson = base64url_decode($bodyB64);
    $payload = json_decode($payloadJson, true);
    if (!is_array($payload)) {
        return null;
    }

    if (!isset($payload['exp']) || time() > (int) $payload['exp']) {
        return null;
    }

    return $payload;
}

function extract_auth_token(): string
{
    $authHeader = $_SERVER['HTTP_AUTHORIZATION'] ?? $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ?? '';
    if ($authHeader === '' && function_exists('getallheaders')) {
        $headers = getallheaders();
        foreach ($headers as $key => $val) {
            if (strcasecmp((string) $key, 'Authorization') === 0) {
                $authHeader = (string) $val;
                break;
            }
            if (strcasecmp((string) $key, 'X-Auth-Token') === 0 && $authHeader === '') {
                return trim((string) $val);
            }
        }
    }

    if ($authHeader !== '' && preg_match('/^Bearer\s+(.+)$/i', trim($authHeader), $m) === 1) {
        return trim($m[1]);
    }

    if (!empty($_SERVER['HTTP_X_AUTH_TOKEN'])) {
        return trim((string) $_SERVER['HTTP_X_AUTH_TOKEN']);
    }

    return '';
}

function require_admin(array $config): array
{
    $token = extract_auth_token();
    if ($token === '') {
        json_out(401, ['error' => 'Authentication required.']);
    }

    $secret = get_jwt_secret($config);
    $claims = verify_jwt($token, $secret);
    if ($claims === null || empty($claims['email'])) {
        json_out(401, ['error' => 'Session expired or invalid token. Please sign in again.']);
    }

    return $claims;
}

function verify_admin_password(string $password, string $storedHash): bool
{
    if ($storedHash === '' || strpos($storedHash, 'REPLACE_WITH_') === 0) {
        return false;
    }

    // Format generated by scripts/hash-password.mjs: $pbkdf2-sha256$iterations$salt$hexDigest
    if (strpos($storedHash, '$pbkdf2-sha256$') === 0) {
        $parts = explode('$', $storedHash);
        // ['', 'pbkdf2-sha256', iterations, salt, hexDigest]
        if (count($parts) !== 5) {
            return false;
        }
        $iterations = (int) $parts[2];
        $salt = $parts[3];
        $expectedHex = strtolower($parts[4]);
        if ($iterations < 10000 || $salt === '' || $expectedHex === '') {
            return false;
        }
        $computedHex = strtolower(hash_pbkdf2('sha256', $password, $salt, $iterations, strlen($expectedHex), false));
        return hash_equals($expectedHex, $computedHex);
    }

    return password_verify($password, $storedHash);
}

// -----------------------------------------------------------------------------
// Database & URL Helpers
// -----------------------------------------------------------------------------
function get_pdo(array $config): PDO
{
    static $pdo = null;
    if ($pdo instanceof PDO) {
        return $pdo;
    }

    $dsn = sprintf(
        'mysql:host=%s;dbname=%s;charset=utf8mb4',
        $config['db_host'] ?? 'localhost',
        $config['db_name'] ?? ''
    );

    try {
        $pdo = new PDO($dsn, (string) ($config['db_user'] ?? ''), (string) ($config['db_pass'] ?? ''), [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            PDO::ATTR_EMULATE_PREPARES => false,
        ]);
        return $pdo;
    } catch (PDOException $e) {
        error_log('Northstar Gallery DB connection error: ' . $e->getMessage());
        json_out(500, ['error' => 'Database connection failed. Check api/config.php credentials.']);
    }
}

function resolve_base_url(array $config): string
{
    $configured = rtrim((string) ($config['base_url'] ?? ''), '/');
    if ($configured !== '') {
        return $configured;
    }

    $https = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
        || (($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https')
        || ((int) ($_SERVER['SERVER_PORT'] ?? 80) === 443);
    $scheme = $https ? 'https' : 'http';
    $host = $_SERVER['HTTP_HOST'] ?? 'localhost';
    $scriptDir = rtrim(str_replace('\\', '/', dirname($_SERVER['SCRIPT_NAME'] ?? '')), '/');

    return "{$scheme}://{$host}{$scriptDir}";
}

function read_json_body(): array
{
    $raw = file_get_contents('php://input');
    if ($raw === false || trim($raw) === '') {
        return [];
    }
    $decoded = json_decode($raw, true);
    if (!is_array($decoded)) {
        json_out(400, ['error' => 'Invalid JSON request body.']);
    }
    return $decoded;
}

function slugify(string $name): string
{
    $slug = strtolower(trim($name));
    $slug = preg_replace('/[^a-z0-9]+/', '-', $slug) ?? '';
    return trim($slug, '-');
}

function resolve_route(): string
{
    if (!empty($_GET['route'])) {
        return '/' . trim((string) $_GET['route'], '/');
    }

    $uriPath = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/';
    $scriptDir = rtrim(str_replace('\\', '/', dirname($_SERVER['SCRIPT_NAME'] ?? '')), '/');
    if ($scriptDir !== '' && $scriptDir !== '/' && strpos($uriPath, $scriptDir) === 0) {
        $uriPath = substr($uriPath, strlen($scriptDir));
    }

    // Strip /index.php prefix if accessed directly
    if (strpos($uriPath, '/index.php') === 0) {
        $uriPath = substr($uriPath, strlen('/index.php'));
    }

    $clean = '/' . trim((string) $uriPath, '/');
    return $clean === '' ? '/' : $clean;
}

// -----------------------------------------------------------------------------
// Route Dispatch
// -----------------------------------------------------------------------------
$method = strtoupper($_SERVER['REQUEST_METHOD'] ?? 'GET');
$route = resolve_route();

// GET / or /health
if ($method === 'GET' && ($route === '/' || $route === '/health')) {
    $pdo = get_pdo($config);
    $pdo->query('SELECT 1');
    json_out(200, ['ok' => true, 'service' => 'northstar-gallery-cms']);
}

// POST /auth/login
if ($method === 'POST' && $route === '/auth/login') {
    $body = read_json_body();
    $email = strtolower(trim((string) ($body['email'] ?? '')));
    $password = (string) ($body['password'] ?? '');

    if ($email === '' || $password === '') {
        json_out(400, ['error' => 'Email and password are required.']);
    }

    $pdo = get_pdo($config);
    $stmt = $pdo->prepare('SELECT id, email, password_hash FROM admins WHERE LOWER(email) = ? LIMIT 1');
    $stmt->execute([$email]);
    $admin = $stmt->fetch();

    $verified = false;
    $resolvedEmail = $email;

    if ($admin && verify_admin_password($password, (string) $admin['password_hash'])) {
        $verified = true;
        $resolvedEmail = (string) $admin['email'];
    } else {
        $cfgEmail = strtolower(trim((string) ($config['admin_email'] ?? '')));
        $cfgHash = (string) ($config['admin_password_hash'] ?? '');
        if ($cfgEmail !== '' && hash_equals($cfgEmail, $email) && verify_admin_password($password, $cfgHash)) {
            $verified = true;
            $resolvedEmail = (string) $config['admin_email'];
        }
    }

    if (!$verified) {
        json_out(401, ['error' => 'Invalid email or password.']);
    }

    $secret = get_jwt_secret($config);
    $ttl = (int) ($config['token_ttl_seconds'] ?? 43200);
    $token = create_jwt(['email' => $resolvedEmail], $secret, $ttl);

    json_out(200, [
        'token' => $token,
        'admin' => ['email' => $resolvedEmail],
        'expiresIn' => $ttl,
    ]);
}

// GET /auth/me
if ($method === 'GET' && $route === '/auth/me') {
    $claims = require_admin($config);
    json_out(200, ['admin' => ['email' => $claims['email']]]);
}

// GET /categories
if ($method === 'GET' && $route === '/categories') {
    $pdo = get_pdo($config);
    $sql = '
        SELECT c.id, c.name, c.slug, c.sort_order, COUNT(g.id) AS item_count
        FROM categories c
        LEFT JOIN gallery_items g ON g.category_id = c.id
        GROUP BY c.id, c.name, c.slug, c.sort_order
        ORDER BY c.sort_order ASC, c.id ASC
    ';
    $rows = $pdo->query($sql)->fetchAll();
    foreach ($rows as &$row) {
        $row['id'] = (int) $row['id'];
        $row['sort_order'] = (int) $row['sort_order'];
        $row['item_count'] = (int) $row['item_count'];
    }
    json_out(200, ['categories' => $rows]);
}

// POST /categories (admin)
if ($method === 'POST' && $route === '/categories') {
    require_admin($config);
    $body = read_json_body();
    $name = strtoupper(trim((string) ($body['name'] ?? '')));

    if ($name === '' || strlen($name) > 80) {
        json_out(400, ['error' => 'Category name must be between 1 and 80 characters.']);
    }

    $slug = slugify($name);
    if ($slug === '') {
        json_out(400, ['error' => 'Category name must contain letters or numbers.']);
    }

    $pdo = get_pdo($config);
    $dupStmt = $pdo->prepare('SELECT id FROM categories WHERE name = ? OR slug = ? LIMIT 1');
    $dupStmt->execute([$name, $slug]);
    if ($dupStmt->fetch()) {
        json_out(409, ['error' => "Category '{$name}' already exists."]);
    }

    $maxOrder = (int) $pdo->query('SELECT COALESCE(MAX(sort_order), 0) FROM categories')->fetchColumn();
    $insert = $pdo->prepare('INSERT INTO categories (name, slug, sort_order) VALUES (?, ?, ?)');
    $insert->execute([$name, $slug, $maxOrder + 1]);

    json_out(201, [
        'category' => [
            'id' => (int) $pdo->lastInsertId(),
            'name' => $name,
            'slug' => $slug,
            'sort_order' => $maxOrder + 1,
            'item_count' => 0,
        ],
    ]);
}

// DELETE /categories/{id} (admin)
if ($method === 'DELETE' && preg_match('#^/categories/(\d+)$#', $route, $m) === 1) {
    require_admin($config);
    $categoryId = (int) $m[1];
    $pdo = get_pdo($config);

    $countStmt = $pdo->prepare('SELECT COUNT(*) FROM gallery_items WHERE category_id = ?');
    $countStmt->execute([$categoryId]);
    if ((int) $countStmt->fetchColumn() > 0) {
        json_out(409, ['error' => 'Delete or move images in this category before removing it.']);
    }

    $del = $pdo->prepare('DELETE FROM categories WHERE id = ?');
    $del->execute([$categoryId]);
    if ($del->rowCount() === 0) {
        json_out(404, ['error' => 'Category not found.']);
    }

    json_out(200, ['deleted' => true, 'id' => $categoryId]);
}

// GET /gallery
if ($method === 'GET' && $route === '/gallery') {
    $pdo = get_pdo($config);
    $baseUrl = resolve_base_url($config);
    $categoryFilter = strtoupper(trim((string) ($_GET['category'] ?? '')));

    $params = [];
    $sql = '
        SELECT g.id, g.category_id, c.name AS category, c.slug AS category_slug,
               g.title, g.type, g.file_path, g.mime_type, g.file_size, g.created_at
        FROM gallery_items g
        INNER JOIN categories c ON c.id = g.category_id
    ';

    if ($categoryFilter !== '' && $categoryFilter !== 'ALL WORKS') {
        $sql .= ' WHERE c.name = ?';
        $params[] = $categoryFilter;
    }

    $sql .= ' ORDER BY g.created_at DESC, g.id DESC';
    $stmt = $pdo->prepare($sql);
    $stmt->execute($params);
    $rows = $stmt->fetchAll();

    $items = [];
    foreach ($rows as $row) {
        $items[] = [
            'id' => 'cms-' . $row['id'],
            'dbId' => (int) $row['id'],
            'categoryId' => (int) $row['category_id'],
            'category' => $row['category'],
            'title' => $row['title'],
            'type' => $row['type'],
            'src' => $baseUrl . '/' . ltrim($row['file_path'], '/'),
            'mimeType' => $row['mime_type'],
            'fileSize' => (int) $row['file_size'],
            'createdAt' => $row['created_at'],
        ];
    }

    json_out(200, ['items' => $items]);
}

// POST /gallery (admin image upload)
if ($method === 'POST' && $route === '/gallery') {
    require_admin($config);

    $categoryId = (int) ($_POST['category_id'] ?? 0);
    $title = trim((string) ($_POST['title'] ?? ''));
    if (strlen($title) > 160) {
        json_out(400, ['error' => 'Title must be 160 characters or less.']);
    }

    if ($categoryId <= 0) {
        json_out(400, ['error' => 'Please select a valid category.']);
    }

    $pdo = get_pdo($config);
    $catStmt = $pdo->prepare('SELECT id, name FROM categories WHERE id = ? LIMIT 1');
    $catStmt->execute([$categoryId]);
    $category = $catStmt->fetch();
    if (!$category) {
        json_out(404, ['error' => 'Selected category does not exist.']);
    }

    if (!isset($_FILES['image']) || !is_array($_FILES['image'])) {
        json_out(400, ['error' => 'Please choose an image file to upload.']);
    }

    $file = $_FILES['image'];
    if (($file['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_OK) {
        json_out(400, ['error' => 'Image upload failed (upload error code ' . (int) ($file['error'] ?? -1) . ').']);
    }

    $maxBytes = (int) ($config['max_upload_bytes'] ?? (10 * 1024 * 1024));
    $fileSize = (int) ($file['size'] ?? 0);
    if ($fileSize <= 0 || $fileSize > $maxBytes) {
        json_out(413, ['error' => 'Image size must be between 1 byte and ' . round($maxBytes / (1024 * 1024)) . ' MB.']);
    }

    $tmpPath = (string) ($file['tmp_name'] ?? '');
    if ($tmpPath === '' || !is_uploaded_file($tmpPath)) {
        json_out(400, ['error' => 'Invalid uploaded file.']);
    }

    // Verify true image content via finfo + getimagesize (never trust filename extension alone)
    $detectedMime = '';
    if (function_exists('finfo_open')) {
        $finfo = finfo_open(FILEINFO_MIME_TYPE);
        if ($finfo !== false) {
            $detectedMime = (string) finfo_file($finfo, $tmpPath);
            finfo_close($finfo);
        }
    }
    $imgInfo = @getimagesize($tmpPath);
    if ($imgInfo === false || empty($imgInfo['mime'])) {
        json_out(400, ['error' => 'Uploaded file is not a valid image.']);
    }
    $mime = $detectedMime !== '' ? $detectedMime : (string) $imgInfo['mime'];

    $allowedMimes = [
        'image/jpeg' => 'jpg',
        'image/png' => 'png',
        'image/webp' => 'webp',
    ];
    if (!isset($allowedMimes[$mime])) {
        json_out(400, ['error' => 'Only JPG, PNG, and WEBP images are supported.']);
    }

    $uploadDir = __DIR__ . '/uploads';
    if (!is_dir($uploadDir) && !mkdir($uploadDir, 0755, true) && !is_dir($uploadDir)) {
        json_out(500, ['error' => 'Failed to create uploads directory on server.']);
    }

    $filename = bin2hex(random_bytes(16)) . '.' . $allowedMimes[$mime];
    $relPath = 'uploads/' . $filename;
    $destPath = $uploadDir . '/' . $filename;

    if (!move_uploaded_file($tmpPath, $destPath)) {
        json_out(500, ['error' => 'Failed to save uploaded image to server storage.']);
    }

    $stmt = $pdo->prepare('
        INSERT INTO gallery_items (category_id, title, type, file_path, mime_type, file_size)
        VALUES (?, ?, ?, ?, ?, ?)
    ');
    $stmt->execute([$categoryId, $title, 'image', $relPath, $mime, $fileSize]);
    $newId = (int) $pdo->lastInsertId();

    $baseUrl = resolve_base_url($config);
    json_out(201, [
        'item' => [
            'id' => 'cms-' . $newId,
            'dbId' => $newId,
            'categoryId' => $categoryId,
            'category' => $category['name'],
            'title' => $title,
            'type' => 'image',
            'src' => $baseUrl . '/' . $relPath,
            'mimeType' => $mime,
            'fileSize' => $fileSize,
        ],
    ]);
}

// DELETE /gallery/{id} (admin)
if ($method === 'DELETE' && preg_match('#^/gallery/(\d+)$#', $route, $m) === 1) {
    require_admin($config);
    $itemId = (int) $m[1];
    $pdo = get_pdo($config);

    $stmt = $pdo->prepare('SELECT id, file_path FROM gallery_items WHERE id = ? LIMIT 1');
    $stmt->execute([$itemId]);
    $item = $stmt->fetch();
    if (!$item) {
        json_out(404, ['error' => 'Gallery item not found.']);
    }

    $del = $pdo->prepare('DELETE FROM gallery_items WHERE id = ?');
    $del->execute([$itemId]);

    $uploadsRoot = realpath(__DIR__ . '/uploads');
    $targetFile = realpath(__DIR__ . '/' . ltrim((string) $item['file_path'], '/'));
    if ($uploadsRoot !== false && $targetFile !== false && strpos($targetFile, $uploadsRoot . DIRECTORY_SEPARATOR) === 0) {
        @unlink($targetFile);
    }

    json_out(200, ['deleted' => true, 'id' => $itemId]);
}

// -----------------------------------------------------------------------------
// Email Helpers (GoDaddy PHP mail() + Optional Brevo HTTPS API)
// -----------------------------------------------------------------------------
function esc_html(string $value): string
{
    return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function strip_header_newlines(string $value): string
{
    return trim((string) preg_replace('/[\r\n\0]+/', ' ', $value));
}

function is_valid_email(string $email): bool
{
    return filter_var(trim($email), FILTER_VALIDATE_EMAIL) !== false;
}

function encode_mime_header_text(string $text): string
{
    $clean = strip_header_newlines($text);
    if ($clean === '') {
        return '';
    }
    if (preg_match('/[^\x20-\x7E]/', $clean) === 1) {
        return '=?UTF-8?B?' . base64_encode($clean) . '?=';
    }
    return $clean;
}

function format_mail_address(string $email, string $name = ''): string
{
    $cleanEmail = strip_header_newlines($email);
    $cleanName = strip_header_newlines($name);
    if ($cleanName === '') {
        return $cleanEmail;
    }
    return '=?UTF-8?B?' . base64_encode($cleanName) . '?= <' . $cleanEmail . '>';
}

function parse_email_list(string $raw): array
{
    $list = [];
    foreach (explode(',', $raw) as $part) {
        $addr = strip_header_newlines($part);
        if ($addr !== '' && is_valid_email($addr)) {
            $list[] = $addr;
        }
    }
    return array_values(array_unique($list));
}

function resolve_mail_settings(array $config): array
{
    $driver = strtolower(trim((string) ($config['mail_driver'] ?? 'php_mail')));
    if ($driver === '') {
        $driver = 'php_mail';
    }

    $fromEmail = trim((string) ($config['mail_from_email'] ?? ''));
    if (!is_valid_email($fromEmail)) {
        $host = strtolower((string) preg_replace('/:\d+$/', '', (string) ($_SERVER['HTTP_HOST'] ?? 'northstarhomes.in')));
        $host = preg_replace('/^www\./', '', $host) ?: 'northstarhomes.in';
        $candidate = 'noreply@' . $host;
        $fromEmail = is_valid_email($candidate) ? $candidate : 'noreply@northstarhomes.in';
    }

    return [
        'driver' => $driver,
        'from_email' => $fromEmail,
        'from_name' => trim((string) ($config['mail_from_name'] ?? 'Northstar Homes')) ?: 'Northstar Homes',
        'brevo_api_key' => trim((string) ($config['brevo_api_key'] ?? '')),
    ];
}

function build_email_layout(
    string $eyebrow,
    string $heading,
    array $rows,
    string $noteLabel = '',
    string $noteValue = '',
    string $footerNote = ''
): array {
    $textLines = [strip_header_newlines($heading) . ' — Northstar Homes', ''];
    $htmlRows = '';

    foreach ($rows as [$label, $value]) {
        $display = trim((string) $value) !== '' ? trim((string) $value) : '—';
        $textLines[] = "{$label}: {$display}";
        $htmlRows .= '<tr>'
            . '<td style="padding:10px 14px;border-bottom:1px solid #D8E6F2;font-weight:600;color:#07294A;width:210px;vertical-align:top;">' . esc_html((string) $label) . '</td>'
            . '<td style="padding:10px 14px;border-bottom:1px solid #D8E6F2;color:#334155;">' . esc_html($display) . '</td>'
            . '</tr>';
    }

    $noteHtml = '';
    if ($noteLabel !== '') {
        $noteDisplay = trim($noteValue) !== '' ? trim($noteValue) : '—';
        $textLines[] = "{$noteLabel}: {$noteDisplay}";
        $noteHtml = '<div style="margin-top:20px;padding:14px;background:#EEF5FB;border-radius:8px;border:1px solid #D8E6F2;">'
            . '<p style="margin:0 0 6px;font-size:12px;font-weight:700;text-transform:uppercase;letter-spacing:1px;color:#0B6FB5;">' . esc_html($noteLabel) . '</p>'
            . '<p style="margin:0;font-size:14px;line-height:1.6;color:#334155;white-space:pre-wrap;">' . esc_html($noteDisplay) . '</p>'
            . '</div>';
    }

    $footerHtml = '';
    if ($footerNote !== '') {
        $textLines[] = $footerNote;
        $footerHtml = '<p style="margin:18px 0 0;font-size:12px;color:#4F6378;">' . esc_html($footerNote) . '</p>';
    }

    $html = '<div style="font-family:Arial,Helvetica,sans-serif;background:#F8F6F2;padding:24px;color:#07294A;">'
        . '<div style="max-width:680px;margin:0 auto;background:#FFFFFF;border:1px solid #D8E6F2;border-radius:10px;overflow:hidden;">'
        . '<div style="background:#07294A;color:#FFFFFF;padding:20px 24px;">'
        . '<p style="margin:0;font-size:11px;letter-spacing:2px;text-transform:uppercase;color:#4FA3E3;">' . esc_html($eyebrow) . '</p>'
        . '<h2 style="margin:6px 0 0;font-size:20px;font-weight:600;color:#FFFFFF;">' . esc_html($heading) . '</h2>'
        . '</div>'
        . '<div style="padding:20px 24px;">'
        . '<table style="width:100%;border-collapse:collapse;font-size:14px;">' . $htmlRows . '</table>'
        . $noteHtml
        . $footerHtml
        . '</div>'
        . '</div>'
        . '</div>';

    return [
        'text' => implode("\n", $textLines),
        'html' => $html,
    ];
}

function send_via_php_mail(array $settings, array $mail): void
{
    $toList = parse_email_list((string) ($mail['to'] ?? ''));
    if (empty($toList)) {
        json_out(500, ['error' => 'Invalid recipient email configuration.']);
    }

    $ccList = parse_email_list((string) ($mail['cc'] ?? ''));
    $altBoundary = 'alt_' . bin2hex(random_bytes(12));

    $altBody = "--{$altBoundary}\r\n"
        . "Content-Type: text/plain; charset=UTF-8\r\n"
        . "Content-Transfer-Encoding: base64\r\n\r\n"
        . chunk_split(base64_encode((string) $mail['text']), 76, "\r\n")
        . "--{$altBoundary}\r\n"
        . "Content-Type: text/html; charset=UTF-8\r\n"
        . "Content-Transfer-Encoding: base64\r\n\r\n"
        . chunk_split(base64_encode((string) $mail['html']), 76, "\r\n")
        . "--{$altBoundary}--\r\n";

    $attachments = $mail['attachments'] ?? [];
    if (empty($attachments)) {
        $contentTypeHeader = "Content-Type: multipart/alternative; boundary=\"{$altBoundary}\"";
        $body = $altBody;
    } else {
        $mixBoundary = 'mix_' . bin2hex(random_bytes(12));
        $contentTypeHeader = "Content-Type: multipart/mixed; boundary=\"{$mixBoundary}\"";
        $body = "--{$mixBoundary}\r\n"
            . "Content-Type: multipart/alternative; boundary=\"{$altBoundary}\"\r\n\r\n"
            . $altBody;

        foreach ($attachments as $att) {
            $rawName = basename((string) ($att['filename'] ?? 'attachment.bin'));
            $safeName = trim((string) preg_replace('/["\\\\\r\n\0]+/', '', $rawName)) ?: 'attachment.bin';
            $encodedName = encode_mime_header_text($safeName);
            $safeMime = strip_header_newlines((string) ($att['mime'] ?? 'application/octet-stream'));

            $body .= "--{$mixBoundary}\r\n"
                . "Content-Type: {$safeMime}; name=\"{$encodedName}\"\r\n"
                . "Content-Transfer-Encoding: base64\r\n"
                . "Content-Disposition: attachment; filename=\"{$encodedName}\"\r\n\r\n"
                . chunk_split(base64_encode((string) ($att['content'] ?? '')), 76, "\r\n");
        }
        $body .= "--{$mixBoundary}--\r\n";
    }

    $fromName = (string) ($mail['from_name'] ?? $settings['from_name']);
    $headers = [
        'MIME-Version: 1.0',
        'From: ' . format_mail_address($settings['from_email'], $fromName),
    ];

    if (!empty($ccList)) {
        $headers[] = 'Cc: ' . implode(', ', $ccList);
    }

    $replyToEmail = trim((string) ($mail['reply_to_email'] ?? ''));
    if ($replyToEmail !== '' && is_valid_email($replyToEmail)) {
        $headers[] = 'Reply-To: ' . format_mail_address($replyToEmail, (string) ($mail['reply_to_name'] ?? ''));
    }

    $headers[] = $contentTypeHeader;
    $headers[] = 'X-Mailer: Northstar-PHP';

    $encodedSubject = encode_mime_header_text((string) $mail['subject']);
    $headerString = implode("\r\n", $headers);
    $toHeader = implode(', ', $toList);

    $extraParams = '';
    if (preg_match('/^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+$/', $settings['from_email']) === 1) {
        $extraParams = '-f' . $settings['from_email'];
    }

    $sent = $extraParams !== ''
        ? @mail($toHeader, $encodedSubject, $body, $headerString, $extraParams)
        : @mail($toHeader, $encodedSubject, $body, $headerString);

    if (!$sent && $extraParams !== '') {
        $sent = @mail($toHeader, $encodedSubject, $body, $headerString);
    }

    if (!$sent) {
        error_log('Northstar PHP mail() failed for subject: ' . strip_header_newlines((string) $mail['subject']));
        json_out(502, [
            'error' => 'Failed to send email via server mail(). Please check GoDaddy email configuration or try again shortly.',
        ]);
    }
}

function send_via_brevo(array $settings, array $mail): void
{
    $apiKey = $settings['brevo_api_key'];
    if ($apiKey === '') {
        json_out(500, ['error' => 'brevo_api_key is not configured in api/config.php.']);
    }
    if (!function_exists('curl_init')) {
        json_out(500, ['error' => 'PHP cURL extension is required when using Brevo email delivery.']);
    }

    $toList = array_map(static fn (string $addr): array => ['email' => $addr], parse_email_list((string) ($mail['to'] ?? '')));
    if (empty($toList)) {
        json_out(500, ['error' => 'Invalid recipient email configuration.']);
    }

    $payload = [
        'sender' => [
            'name' => (string) ($mail['from_name'] ?? $settings['from_name']),
            'email' => $settings['from_email'],
        ],
        'to' => $toList,
        'subject' => strip_header_newlines((string) $mail['subject']),
        'textContent' => (string) $mail['text'],
        'htmlContent' => (string) $mail['html'],
    ];

    $ccList = array_map(static fn (string $addr): array => ['email' => $addr], parse_email_list((string) ($mail['cc'] ?? '')));
    if (!empty($ccList)) {
        $payload['cc'] = $ccList;
    }

    $replyToEmail = trim((string) ($mail['reply_to_email'] ?? ''));
    if ($replyToEmail !== '' && is_valid_email($replyToEmail)) {
        $payload['replyTo'] = ['email' => $replyToEmail];
        $replyToName = strip_header_newlines((string) ($mail['reply_to_name'] ?? ''));
        if ($replyToName !== '') {
            $payload['replyTo']['name'] = $replyToName;
        }
    }

    $attachments = $mail['attachments'] ?? [];
    if (!empty($attachments)) {
        $payload['attachment'] = array_map(
            static fn (array $att): array => [
                'name' => basename((string) ($att['filename'] ?? 'attachment.bin')),
                'content' => base64_encode((string) ($att['content'] ?? '')),
            ],
            $attachments
        );
    }

    $ch = curl_init('https://api.brevo.com/v3/smtp/email');
    curl_setopt_array($ch, [
        CURLOPT_POST => true,
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_TIMEOUT => 20,
        CURLOPT_HTTPHEADER => [
            'accept: application/json',
            'content-type: application/json',
            'api-key: ' . $apiKey,
        ],
        CURLOPT_POSTFIELDS => json_encode($payload, JSON_UNESCAPED_SLASHES),
    ]);

    $responseBody = curl_exec($ch);
    $httpCode = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
    $curlError = curl_error($ch);
    curl_close($ch);

    if ($responseBody === false || $httpCode < 200 || $httpCode >= 300) {
        error_log("Northstar Brevo API failed ({$httpCode}): {$curlError} {$responseBody}");
        json_out(502, [
            'error' => 'Failed to deliver email via Brevo API. Please check api/config.php settings or try again shortly.',
        ]);
    }
}

function send_app_email(array $config, array $mail): void
{
    $overrideTo = trim((string) ($config['test_override_to'] ?? ''));
    if ($overrideTo !== '' && is_valid_email($overrideTo)) {
        $intendedTo = trim((string) ($mail['to'] ?? ''));
        $intendedCc = trim((string) ($mail['cc'] ?? ''));
        $routingBanner = "[TEST MODE] Intended To: {$intendedTo}"
            . ($intendedCc !== '' ? " | CC: {$intendedCc}" : '');
        $mail['to'] = $overrideTo;
        $mail['cc'] = '';
        $mail['subject'] = '[TEST] ' . (string) ($mail['subject'] ?? '');
        $mail['text'] = $routingBanner . "\n\n" . (string) ($mail['text'] ?? '');
        $mail['html'] = '<div style="background:#FEF3C7;color:#92400E;padding:10px 14px;font-family:Arial,sans-serif;font-size:13px;border:1px solid #F59E0B;margin-bottom:12px;">'
            . esc_html($routingBanner)
            . '</div>' . (string) ($mail['html'] ?? '');
    }

    $settings = resolve_mail_settings($config);
    if ($settings['driver'] === 'brevo') {
        send_via_brevo($settings, $mail);
        return;
    }
    if ($settings['driver'] !== 'php_mail') {
        json_out(500, ['error' => 'Unsupported mail_driver configured in api/config.php. Use php_mail or brevo.']);
    }
    send_via_php_mail($settings, $mail);
}

// -----------------------------------------------------------------------------
// Email Form Endpoints
// -----------------------------------------------------------------------------
// POST /career-apply (multipart/form-data with resume attachment)
if ($method === 'POST' && $route === '/career-apply') {
    if (empty($_POST) && empty($_FILES) && (int) ($_SERVER['CONTENT_LENGTH'] ?? 0) > 0) {
        json_out(413, ['error' => 'Submitted upload exceeds server limit. Please keep your resume file at 4 MB or less.']);
    }

    $fields = [];
    foreach ($_POST as $k => $v) {
        $fields[(string) $k] = is_string($v) ? trim($v) : '';
    }

    $requiredFields = [
        ['fullName', 'Full Name'],
        ['mobileNumber', 'Mobile Number'],
        ['emailAddress', 'Email Address'],
        ['currentLocation', 'Current Location'],
        ['positionAppliedFor', 'Position Applied For'],
        ['department', 'Department'],
        ['totalExperience', 'Total Experience'],
    ];

    foreach ($requiredFields as [$key, $label]) {
        if (($fields[$key] ?? '') === '') {
            json_out(400, ['error' => "{$label} is required."]);
        }
    }

    if (!is_valid_email($fields['emailAddress'])) {
        json_out(400, ['error' => 'Please provide a valid email address.']);
    }

    $consent = strtolower($fields['consent'] ?? '');
    if (!in_array($consent, ['true', 'on', '1'], true)) {
        json_out(400, ['error' => 'Recruitment consent is required.']);
    }

    if (empty($_FILES['resume'])) {
        json_out(400, ['error' => 'Please attach your Resume / CV (PDF, DOC, or DOCX).']);
    }

    $resumeFile = $_FILES['resume'];
    $uploadError = (int) ($resumeFile['error'] ?? UPLOAD_ERR_NO_FILE);
    if ($uploadError === UPLOAD_ERR_INI_SIZE || $uploadError === UPLOAD_ERR_FORM_SIZE) {
        json_out(413, ['error' => 'Resume file size must be 4 MB or less.']);
    }
    if ($uploadError !== UPLOAD_ERR_OK) {
        json_out(400, ['error' => 'Please attach your Resume / CV (PDF, DOC, or DOCX).']);
    }

    $maxResumeBytes = 4 * 1024 * 1024;
    $resumeSize = (int) ($resumeFile['size'] ?? 0);
    if ($resumeSize <= 0) {
        json_out(400, ['error' => 'Attached resume file is empty.']);
    }
    if ($resumeSize > $maxResumeBytes) {
        json_out(413, ['error' => 'Resume file size must be 4 MB or less.']);
    }

    $originalName = basename((string) ($resumeFile['name'] ?? 'resume'));
    $ext = strtolower(pathinfo($originalName, PATHINFO_EXTENSION));
    $extMimeMap = [
        'pdf' => 'application/pdf',
        'doc' => 'application/msword',
        'docx' => 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    ];
    if (!isset($extMimeMap[$ext])) {
        json_out(400, ['error' => 'Only PDF, DOC, or DOCX resume files are accepted.']);
    }

    $tmpPath = (string) ($resumeFile['tmp_name'] ?? '');
    $resumeBytes = $tmpPath !== '' ? @file_get_contents($tmpPath) : false;
    if ($resumeBytes === false || $resumeBytes === '') {
        json_out(500, ['error' => 'Unable to read uploaded resume file.']);
    }

    $fieldRows = [
        ['Full Name', $fields['fullName'] ?? ''],
        ['Mobile Number', $fields['mobileNumber'] ?? ''],
        ['Email Address', $fields['emailAddress'] ?? ''],
        ['Current Location', $fields['currentLocation'] ?? ''],
        ['Position Applied For', $fields['positionAppliedFor'] ?? ''],
        ['Department', $fields['department'] ?? ''],
        ['Total Experience', $fields['totalExperience'] ?? ''],
        ['Current / Previous Company', $fields['currentCompany'] ?? ''],
        ['Current CTC (LPA)', $fields['currentCtc'] ?? ''],
        ['Expected CTC (LPA)', $fields['expectedCtc'] ?? ''],
        ['Notice Period', $fields['noticePeriod'] ?? ''],
    ];

    $content = build_email_layout(
        'Northstar Homes · Careers',
        'New Job Application: ' . $fields['positionAppliedFor'],
        $fieldRows,
        'Why Northstar / Candidate Note',
        $fields['message'] ?? '',
        'Attached Resume: ' . $originalName
    );

    $recipient = trim((string) ($config['career_to'] ?? 'career@northstar.in'));
    $ccRecipient = array_key_exists('career_cc', $config)
        ? trim((string) $config['career_cc'])
        : 'hr@northstar.in';

    send_app_email($config, [
        'from_name' => 'Northstar Homes Careers',
        'to' => $recipient,
        'cc' => $ccRecipient,
        'reply_to_email' => $fields['emailAddress'],
        'reply_to_name' => $fields['fullName'],
        'subject' => 'Career Application: ' . strip_header_newlines($fields['positionAppliedFor']) . ' — ' . strip_header_newlines($fields['fullName']),
        'text' => $content['text'],
        'html' => $content['html'],
        'attachments' => [
            [
                'filename' => $originalName,
                'mime' => $extMimeMap[$ext],
                'content' => $resumeBytes,
            ],
        ],
    ]);

    json_out(200, ['success' => true, 'message' => 'Application sent successfully.']);
}

// POST /contact-submit (application/json)
if ($method === 'POST' && $route === '/contact-submit') {
    $payload = read_json_body();
    $type = trim((string) ($payload['type'] ?? ''));

    $routeConfigs = [
        'general' => [
            'label' => 'General Enquiry',
            'to' => 'Admin@northstar.in',
            'cc' => 'marketing@northstar.in',
            'fields' => [
                ['name', 'Name'],
                ['mobile', 'Mobile'],
                ['email', 'Email'],
                ['remarks', 'Remarks'],
            ],
        ],
        'channel-partner' => [
            'label' => 'Channel Partner Registration',
            'to' => 'CBO@northstar.in',
            'cc' => 'marketing@northstar.in',
            'fields' => [
                ['name', 'Name'],
                ['mobile', 'Mobile'],
                ['email', 'Email'],
                ['rera', 'RERA Reg No.'],
                ['remarks', 'Remark'],
            ],
        ],
        'land-owner' => [
            'label' => 'Land Owner / Joint Development',
            'to' => 'md@northstar.in',
            'cc' => 'cbo@northstar.in',
            'fields' => [
                ['name', 'Name'],
                ['mobile', 'Mobile'],
                ['email', 'Email'],
                ['location', 'Location'],
                ['remarks', 'Remark'],
            ],
        ],
        'vendor' => [
            'label' => 'Vendor / Contractor Enquiry',
            'fields' => [
                ['enquiryType', 'Vendor / Contractor'],
                ['name', 'Name'],
                ['mobile', 'Mobile'],
                ['email', 'Email'],
                ['remarks', 'Remark'],
            ],
        ],
    ];

    if (!isset($routeConfigs[$type])) {
        json_out(400, ['error' => 'Unsupported enquiry type.']);
    }

    $cfg = $routeConfigs[$type];
    foreach ($cfg['fields'] as [$key, $fieldLabel]) {
        if (trim((string) ($payload[$key] ?? '')) === '') {
            json_out(400, ['error' => "{$fieldLabel} is required."]);
        }
    }

    $senderEmail = trim((string) ($payload['email'] ?? ''));
    if (!is_valid_email($senderEmail)) {
        json_out(400, ['error' => 'Please provide a valid email address.']);
    }

    $routingLabel = $cfg['label'];
    $to = $cfg['to'] ?? '';
    $cc = $cfg['cc'] ?? '';

    if ($type === 'vendor') {
        $vendorRecipients = [
            'Vendor' => 'Procure@northstar.in',
            'Contractor' => 'Qs@northstar.in',
        ];
        $selectedType = trim((string) ($payload['enquiryType'] ?? ''));
        if (!isset($vendorRecipients[$selectedType])) {
            json_out(400, ['error' => 'Please select Vendor or Contractor.']);
        }
        $routingLabel = "{$selectedType} Enquiry";
        $to = $vendorRecipients[$selectedType];
        $cc = '';
    }

    $rows = [];
    $remarksLabel = 'Remarks';
    foreach ($cfg['fields'] as [$key, $fieldLabel]) {
        if ($key === 'remarks') {
            $remarksLabel = $fieldLabel;
            continue;
        }
        $rows[] = [$fieldLabel, trim((string) ($payload[$key] ?? ''))];
    }

    $content = build_email_layout(
        'Northstar Homes · Contact Us',
        $routingLabel,
        $rows,
        $remarksLabel,
        trim((string) ($payload['remarks'] ?? ''))
    );

    $senderName = trim((string) ($payload['name'] ?? ''));
    send_app_email($config, [
        'from_name' => 'Northstar Homes Enquiries',
        'to' => $to,
        'cc' => $cc,
        'reply_to_email' => $senderEmail,
        'reply_to_name' => $senderName,
        'subject' => "{$routingLabel}: " . strip_header_newlines($senderName),
        'text' => $content['text'],
        'html' => $content['html'],
    ]);

    json_out(200, ['success' => true, 'message' => 'Enquiry sent successfully.']);
}

// POST /project-enquiry (application/json — active once project_enquiry_to is configured in config.php)
if ($method === 'POST' && $route === '/project-enquiry') {
    $recipient = trim((string) ($config['project_enquiry_to'] ?? ''));
    if ($recipient === '' || !is_valid_email($recipient)) {
        json_out(501, ['error' => 'Project enquiry recipient email is not configured in api/config.php.']);
    }

    $payload = read_json_body();
    $name = trim((string) ($payload['name'] ?? ''));
    $mobile = trim((string) ($payload['mobile'] ?? ''));
    $email = trim((string) ($payload['email'] ?? ''));
    $message = trim((string) ($payload['message'] ?? ''));
    $projectTitle = trim((string) ($payload['projectTitle'] ?? 'Northstar Project'));
    $projectLocation = trim((string) ($payload['projectLocation'] ?? ''));

    if ($name === '' || $mobile === '') {
        json_out(400, ['error' => 'Name and Mobile are required.']);
    }
    if ($email !== '' && !is_valid_email($email)) {
        json_out(400, ['error' => 'Please provide a valid email address.']);
    }

    $rows = [
        ['Project', $projectTitle],
        ['Location', $projectLocation],
        ['Name', $name],
        ['Mobile', $mobile],
        ['Email', $email],
    ];

    $content = build_email_layout(
        'Northstar Homes · Project Enquiry',
        "Project Enquiry: {$projectTitle}",
        $rows,
        'Message',
        $message
    );

    send_app_email($config, [
        'from_name' => 'Northstar Homes Enquiries',
        'to' => $recipient,
        'cc' => trim((string) ($config['project_enquiry_cc'] ?? '')),
        'reply_to_email' => $email,
        'reply_to_name' => $name,
        'subject' => 'Project Enquiry (' . strip_header_newlines($projectTitle) . '): ' . strip_header_newlines($name),
        'text' => $content['text'],
        'html' => $content['html'],
    ]);

    json_out(200, ['success' => true, 'message' => 'Project enquiry sent successfully.']);
}

json_out(404, ['error' => 'Endpoint not found.']);
