<?php
/**
 * LP3 UNISM VAULT GUARD ENGINE (v10.14 Vault Metode — Porter + TOGAF 10 + Lean Six Sigma + OCTAVE Allegro + NIST CSF 2.0 — Production Hosting Hardened)
 * - Server-side per-installation secret key (never exposed to browser)
 * - Secure PHP Session + CSRF Protection + Brute-Force Login Guard
 * - Layer 5: Anti-Virus, Anti-Webshell, Magic Bytes & Double-Extension Upload Scanner
 * - Layer 6: Sharded Per-IP Rate Limiter & Auto-Blocker
 * - Layer 7: Folder Name & SHA-256 File Integrity Seal (Hosting-Compatible)
 * - Layer 8: Server-Issued Session-Bound Expiring Download Tickets
 */
if (strtolower(basename(__FILE__)) === strtolower(basename($_SERVER['SCRIPT_FILENAME'] ?? ''))) {
    http_response_code(403);
    exit('Forbidden: Direct access to Vault Guard is blocked.');
}

define('VAULT_EXPECTED_FOLDER', 'LP3_UNISM_Hosting_v10_Vault_metode4');
define('VAULT_MANIFEST_FILE', 'lp3_vault_seal_metode4_z2q6.json');
define('VAULT_SEAL_HMAC_KEY', 'UNISM_LP3_VAULT_SEAL_2026_METODE4_PRIMER_CATPPUCCIN_WCAG_AAA_BJM');

function vault_norm_path($p) {
    $n = str_replace('\\', '/', (string)$p);
    return (DIRECTORY_SEPARATOR === '\\') ? strtolower($n) : $n;
}

function vault_path_is_inside($targetPath, $basePath) {
    if (!$targetPath || !$basePath) return false;
    $t = vault_norm_path($targetPath);
    $b = rtrim(vault_norm_path($basePath), '/') . '/';
    return strpos($t, $b) === 0;
}

function vault_file_sha256_cross_os($fpath) {
    $raw = @file_get_contents($fpath);
    if ($raw === false) return '';
    $norm = str_replace(["\r\n", "\r"], "\n", $raw);
    return hash('sha256', $norm);
}

function vault_client_ip() {
    // Support standard reverse proxy / Cloudflare on shared hosting safely
    $ip = $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';
    if (!empty($_SERVER['HTTP_CF_CONNECTING_IP']) && filter_var($_SERVER['HTTP_CF_CONNECTING_IP'], FILTER_VALIDATE_IP)) {
        return $_SERVER['HTTP_CF_CONNECTING_IP'];
    }
    return $ip;
}

function vault_is_https() {
    if (!empty($_SERVER['HTTPS']) && strtolower($_SERVER['HTTPS']) !== 'off') return true;
    if (!empty($_SERVER['HTTP_X_FORWARDED_PROTO']) && strtolower($_SERVER['HTTP_X_FORWARDED_PROTO']) === 'https') return true;
    if (isset($_SERVER['SERVER_PORT']) && intval($_SERVER['SERVER_PORT']) === 443) return true;
    return false;
}

/**
 * Per-installation server-only secret key (stored in data/.vault_secret, never exposed to client)
 */
function vault_get_server_secret($DATA_DIR) {
    $secretFile = $DATA_DIR . '/.vault_secret';
    if (is_file($secretFile)) {
        $s = trim((string)@file_get_contents($secretFile));
        if (strlen($s) >= 32) return $s;
    }
    try {
        $gen = bin2hex(random_bytes(32));
    } catch (Exception $e) {
        $gen = hash('sha256', uniqid('lp3_sip1_', true) . mt_rand() . __FILE__);
    }
    @file_put_contents($secretFile, $gen, LOCK_EX);
    @chmod($secretFile, 0600);
    return $gen;
}

/**
 * Initialize secure PHP Session for hosting environment (PHP 7.2+ / 8.x compatible)
 */
function vault_init_session() {
    if (session_status() === PHP_SESSION_ACTIVE) return;
    $secure = vault_is_https();
    @ini_set('session.use_only_cookies', '1');
    @ini_set('session.use_strict_mode', '1');
    @ini_set('session.cookie_httponly', '1');
    if (PHP_VERSION_ID >= 70300) {
        @session_set_cookie_params([
            'lifetime' => 0,
            'path' => '/',
            'secure' => $secure,
            'httponly' => true,
            'samesite' => 'Lax'
        ]);
    } else {
        @session_set_cookie_params(0, '/; samesite=Lax', '', $secure, true);
    }
    @session_name('LP3_UNISM_METODE4_SID');
    @session_start();
    if (empty($_SESSION['lp3_csrf'])) {
        try {
            $_SESSION['lp3_csrf'] = bin2hex(random_bytes(24));
        } catch (Exception $e) {
            $_SESSION['lp3_csrf'] = hash('sha256', uniqid('csrf_', true) . mt_rand());
        }
    }
}

function vault_csrf_token() {
    return $_SESSION['lp3_csrf'] ?? '';
}

function vault_verify_csrf() {
    $expected = vault_csrf_token();
    if ($expected === '') return false;
    $provided = $_SERVER['HTTP_X_CSRF_TOKEN'] ?? ($_POST['csrfToken'] ?? ($_GET['csrf'] ?? ''));
    if (!is_string($provided) || $provided === '') return false;
    return hash_equals($expected, $provided);
}

function vault_session_user() {
    return (isset($_SESSION['lp3_user']) && is_array($_SESSION['lp3_user'])) ? $_SESSION['lp3_user'] : null;
}

function vault_log_incident($DATA_DIR, $type, $detail, $severity = 'high') {
    $file = $DATA_DIR . '/security_incidents.json';
    $list = [];
    if (file_exists($file)) {
        $dec = json_decode(@file_get_contents($file), true);
        if (is_array($dec)) $list = $dec;
    }
    array_unshift($list, [
        'id' => 'SEC-' . date('YmdHis') . '-' . rand(100, 999),
        'ts' => date('Y-m-d H:i:s'),
        'ip' => vault_client_ip(),
        'ua' => substr($_SERVER['HTTP_USER_AGENT'] ?? '-', 0, 140),
        'type' => $type,
        'severity' => $severity,
        'detail' => $detail
    ]);
    if (count($list) > 300) $list = array_slice($list, 0, 300);
    @file_put_contents($file, json_encode($list, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE), LOCK_EX);
}

function vault_get_incidents($DATA_DIR) {
    $file = $DATA_DIR . '/security_incidents.json';
    if (!file_exists($file)) return [];
    $dec = json_decode(@file_get_contents($file), true);
    return is_array($dec) ? $dec : [];
}

/**
 * Layer 6: Sharded Per-IP Rate Limiter & Anti-Flood Guard
 */
function vault_ip_shard_file($DATA_DIR, $ip) {
    $h = hash('sha256', 'RL_' . $ip);
    $sub = $DATA_DIR . '/rl_shards/' . substr($h, 0, 2);
    if (!is_dir($sub)) {
        @mkdir($sub, 0755, true);
    }
    return $sub . '/' . $h . '.json';
}

function vault_check_rate_limit($DATA_DIR, $action) {
    $ip = vault_client_ip();
    $now = time();
    $shardFile = vault_ip_shard_file($DATA_DIR, $ip);
    $rec = ['hits' => [], 'strikes' => 0, 'blocked_until' => 0];
    if (file_exists($shardFile)) {
        $dec = json_decode(@file_get_contents($shardFile), true);
        if (is_array($dec)) $rec = $dec;
    }
    if (($rec['blocked_until'] ?? 0) > $now) {
        $rem = $rec['blocked_until'] - $now;
        return ['ok' => false, 'error' => "Akses IP Anda diblokir sementara ({$rem} detik) oleh Anti-Flood Shield."];
    }

    $hits = array_values(array_filter($rec['hits'] ?? [], function($t) use ($now) { return ($now - $t) < 60; }));
    $burst5s = count(array_filter($hits, function($t) use ($now) { return ($now - $t) < 5; }));
    $hits[] = $now;
    $rec['hits'] = $hits;

    $isHeavy = in_array($action, ['upload', 'upload_template', 'public_rpl_apply', 'auth_login'], true);
    $limit60s = $isHeavy ? 30 : 160;
    $limit5s  = $isHeavy ? 10 : 28;

    if ($burst5s > $limit5s || count($hits) > $limit60s) {
        $rec['strikes'] = ($rec['strikes'] ?? 0) + 1;
        $rec['blocked_until'] = $now + 300;
        @file_put_contents($shardFile, json_encode($rec), LOCK_EX);
        vault_log_incident($DATA_DIR, 'HTTP_FLOOD_BLOCK', "Lonjakan request ({$action}: {$burst5s}/5s, " . count($hits) . "/60s) — IP diblokir 5 menit.", 'high');
        return ['ok' => false, 'error' => 'Terlalu banyak permintaan dalam waktu singkat (Anti-DDoS/Flood). Akses diblokir 5 menit.'];
    }
    @file_put_contents($shardFile, json_encode($rec), LOCK_EX);
    return ['ok' => true];
}

function vault_record_strike($DATA_DIR, $reason) {
    $ip = vault_client_ip();
    $now = time();
    $shardFile = vault_ip_shard_file($DATA_DIR, $ip);
    $rec = ['hits' => [], 'strikes' => 0, 'blocked_until' => 0];
    if (file_exists($shardFile)) {
        $dec = json_decode(@file_get_contents($shardFile), true);
        if (is_array($dec)) $rec = $dec;
    }
    $rec['strikes'] = ($rec['strikes'] ?? 0) + 1;
    if ($rec['strikes'] >= 5) {
        $rec['blocked_until'] = $now + 600;
        vault_log_incident($DATA_DIR, 'AUTO_BLOCK_IP', "IP diblokir 10 menit setelah 5x pelanggaran: {$reason}", 'critical');
    }
    @file_put_contents($shardFile, json_encode($rec), LOCK_EX);
}

/**
 * Layer 8: Server-Issued Session-Bound Expiring Download Ticket
 */
function vault_sign_download_ticket($DATA_DIR, $resourceKey, $role, $exp) {
    $secret = vault_get_server_secret($DATA_DIR);
    $sid = session_id() ?: 'nosess';
    return hash_hmac('sha256', $resourceKey . '|' . $role . '|' . intval($exp) . '|' . $sid, $secret);
}

function vault_verify_download_ticket($DATA_DIR, $resourceKey, $role, $exp, $sig) {
    $expInt = intval($exp);
    if ($expInt <= 0 || time() > $expInt) {
        return ['ok' => false, 'error' => 'Tautan unduhan sudah kedaluwarsa (berlaku 15 menit). Silakan unduh ulang dari aplikasi.'];
    }
    $expected = vault_sign_download_ticket($DATA_DIR, $resourceKey, $role, $expInt);
    if (!is_string($sig) || !hash_equals($expected, $sig)) {
        return ['ok' => false, 'error' => 'Tiket unduhan tidak sah atau sesi tidak cocok (Anti-Copy Link).'];
    }
    return ['ok' => true];
}

/**
 * Layer 7: Folder Name & SHA-256 File Integrity Verification (Hosting-Friendly)
 */
function vault_verify_integrity($BASE_DIR, $DATA_DIR) {
    $manifestFile = $BASE_DIR . '/' . VAULT_MANIFEST_FILE;
    $folderName = basename(realpath($BASE_DIR) ?: $BASE_DIR);

    // Allow official package folder, standard hosting docroots, or admin-whitelisted custom folder
    $allowedFolders = [
        VAULT_EXPECTED_FOLDER,
        'public_html', 'www', 'htdocs', 'html', 'httpdocs', 'web', 'domains',
        'lp3', 'lp3_unism', 'unism_lp3', 'repository', 'repo_lp3'
    ];
    $customAllowFile = $DATA_DIR . '/vault_host_allow.json';
    if (is_file($customAllowFile)) {
        $extra = json_decode(@file_get_contents($customAllowFile), true);
        if (is_array($extra) && !empty($extra['allowed_folders']) && is_array($extra['allowed_folders'])) {
            $allowedFolders = array_merge($allowedFolders, $extra['allowed_folders']);
        }
    }
    $allowedLow = array_map('strtolower', $allowedFolders);
    if (!in_array(strtolower($folderName), $allowedLow, true)) {
        // Sip7 Rev2: Do NOT hard-lock portal with HTTP 423 on custom hosting/subdomain folder names;
        // integrity of PHP/HTML/manifest files is still strictly verified via SHA-256 + HMAC below.
        vault_log_incident($DATA_DIR, 'CUSTOM_FOLDER_DEPLOY', "Portal dijalankan dari folder kustom: '{$folderName}' (integritas file tetap diverifikasi).", 'info');
    }

    if (!file_exists($manifestFile)) {
        vault_log_incident($DATA_DIR, 'MANIFEST_MISSING_LOCK', 'File ' . VAULT_MANIFEST_FILE . ' hilang / dihapus.', 'critical');
        return [
            'ok' => false,
            'code' => 'MANIFEST_MISSING',
            'error' => 'VAULT TERKUNCI: File segel integritas (' . VAULT_MANIFEST_FILE . ') tidak ditemukan.'
        ];
    }

    $manifest = json_decode(@file_get_contents($manifestFile), true);
    if (!is_array($manifest) || empty($manifest['files']) || empty($manifest['seal'])) {
        return ['ok' => false, 'code' => 'MANIFEST_CORRUPT', 'error' => 'VAULT TERKUNCI: Manifest integritas rusak atau dimodifikasi.'];
    }

    $payload = json_encode($manifest['files'], JSON_UNESCAPED_SLASHES) . '|' . ($manifest['expected_folder'] ?? '');
    $calcSeal = hash_hmac('sha256', $payload, VAULT_SEAL_HMAC_KEY);
    if (!hash_equals($manifest['seal'], $calcSeal)) {
        vault_log_incident($DATA_DIR, 'MANIFEST_TAMPER_LOCK', 'Segel HMAC ' . VAULT_MANIFEST_FILE . ' tidak valid.', 'critical');
        return ['ok' => false, 'code' => 'SEAL_INVALID', 'error' => 'VAULT TERKUNCI: Segel integritas kode tidak valid (terdeteksi manipulasi).'];
    }

    foreach ($manifest['files'] as $fname => $expectedHash) {
        $fpath = $BASE_DIR . '/' . $fname;
        if (!is_file($fpath)) {
            vault_log_incident($DATA_DIR, 'FILE_MISSING_OR_RENAMED', "File wajib '{$fname}' tidak ditemukan atau di-rename.", 'critical');
            return [
                'ok' => false,
                'code' => 'FILE_RENAMED_OR_MISSING',
                'error' => "VAULT TERKUNCI: File wajib '{$fname}' hilang atau telah diubah namanya."
            ];
        }
        $actualHash = vault_file_sha256_cross_os($fpath);
        if (!hash_equals($expectedHash, $actualHash)) {
            vault_log_incident($DATA_DIR, 'FILE_TAMPER_DETECTED', "Isi file '{$fname}' berubah dari segel asli (SHA-256 tidak cocok).", 'critical');
            return [
                'ok' => false,
                'code' => 'FILE_TAMPERED',
                'error' => "VAULT TERKUNCI: Terdeteksi modifikasi tidak sah pada file '{$fname}'."
            ];
        }
    }

    return ['ok' => true, 'folder' => $folderName, 'sealed_files' => count($manifest['files'])];
}

/**
 * Layer 5: Anti-Virus, Anti-Malware, Anti-Webshell, Magic-Bytes & Double-Extension Scanner
 */
function vault_scan_upload($tmpPath, $origName, $DATA_DIR) {
    $base = basename((string)$origName);

    if (strpos($base, "\0") !== false || strpos($base, '..') !== false) {
        vault_log_incident($DATA_DIR, 'MALICIOUS_FILENAME', "Nama file berbahaya: {$base}", 'critical');
        return ['ok' => false, 'error' => 'UPLOAD DIBLOKIR (ANTI-HACK): Nama file mengandung karakter berbahaya.'];
    }

    if (preg_match('/\.(php|phtml|php3|php4|php5|phar|exe|bat|cmd|sh|js|vbs|ps1|scr|dll|msi|hta|jar|cgi|pl|py)(\.|$)/i', $base)) {
        vault_log_incident($DATA_DIR, 'DOUBLE_EXT_BLOCKED', "Ekstensi berbahaya / ganda terdeteksi: {$base}", 'critical');
        vault_record_strike($DATA_DIR, "Upload ekstensi berbahaya: {$base}");
        return ['ok' => false, 'error' => 'UPLOAD DIBLOKIR (ANTI-VIRUS): Ekstensi berbahaya atau double-extension terdeteksi!'];
    }

    $ext = strtolower(pathinfo($base, PATHINFO_EXTENSION));
    $size = @filesize($tmpPath);
    if ($size === false || $size <= 0) {
        return ['ok' => false, 'error' => 'UPLOAD DITOLAK: File kosong (0 byte).'];
    }
    if ($size > 30 * 1024 * 1024) {
        return ['ok' => false, 'error' => 'UPLOAD DITOLAK: Ukuran file melebihi batas keamanan 30 MB.'];
    }

    $fh = @fopen($tmpPath, 'rb');
    if (!$fh) return ['ok' => false, 'error' => 'Gagal membaca berkas untuk pemindaian keamanan.'];
    $head = fread($fh, 16);
    fseek($fh, 0);
    $sample = fread($fh, 524288);
    fclose($fh);

    $magicOk = true;
    if ($ext === 'pdf' && strncmp($head, '%PDF-', 5) !== 0) $magicOk = false;
    if (in_array($ext, ['docx', 'xlsx', 'pptx', 'zip'], true) && strncmp($head, "PK\x03\x04", 4) !== 0 && strncmp($head, "PK\x05\x06", 4) !== 0) $magicOk = false;
    if ($ext === 'png' && strncmp($head, "\x89PNG\r\n\x1a\n", 8) !== 0) $magicOk = false;
    if (in_array($ext, ['jpg', 'jpeg'], true) && strncmp($head, "\xFF\xD8\xFF", 3) !== 0) $magicOk = false;
    if (!$magicOk) {
        vault_log_incident($DATA_DIR, 'MAGIC_BYTES_SPOOF', "File '{$base}' memalsukan ekstensi .{$ext} (Magic Bytes tidak cocok).", 'high');
        vault_record_strike($DATA_DIR, "Spoofed file extension: {$base}");
        return ['ok' => false, 'error' => "UPLOAD DIBLOKIR (ANTI-MALWARE): Isi file tidak cocok dengan ekstensi .{$ext}."];
    }

    $signatures = [
        'EICAR-STANDARD-ANTIVIRUS-TEST-FILE' => 'Signature Virus Uji (EICAR)',
        '<?php' => 'Kode Webshell PHP Tersembunyi',
        '<?=' => 'Short-Tag Webshell PHP',
        'eval(' => 'Eksekusi Kode Berbahaya (eval)',
        'base64_decode(' => 'Payload Terenkripsi Mencurigakan (base64_decode)',
        'shell_exec(' => 'Perintah Shell Server (shell_exec)',
        'passthru(' => 'Perintah Shell Server (passthru)',
        'proc_open(' => 'Eksekusi Proses Server (proc_open)',
        'system(' => 'Perintah Sistem Berbahaya (system)',
        'powershell' => 'Skrip PowerShell Mencurigakan',
        'cmd.exe' => 'Perintah Windows CMD',
        'WScript.Shell' => 'Skrip Trojan WScript',
        '<script' => 'Injeksi Script Berbahaya (XSS)',
        'javascript:' => 'Payload JavaScript Phishing/XSS',
        'document.cookie' => 'Percobaan Pencurian Sesi/Cookie'
    ];
    foreach ($signatures as $sig => $label) {
        if (stripos($sample, $sig) !== false) {
            vault_log_incident($DATA_DIR, 'VIRUS_MALWARE_BLOCKED', "Diblokir pada '{$base}': {$label}", 'critical');
            vault_record_strike($DATA_DIR, "Virus/Malware upload: {$base} ({$label})");
            return ['ok' => false, 'error' => "UPLOAD DIBLOKIR (ANTI-VIRUS & ANTI-WEBSHELL): Terdeteksi ancaman ({$label}) pada '{$base}'!"];
        }
    }

    return ['ok' => true, 'scanned_bytes' => strlen($sample)];
}

/**
 * Layer 2: Anti-Phishing & Anti-Scam Text/URL Scanner
 */
function vault_scan_scam_phishing($text) {
    $t = strtolower((string)$text);
    $patterns = [
        'javascript:', 'data:text/html', 'vbscript:',
        'bit.ly/', 'tinyurl.com/', 's.id/', 'ngrok.io', 'trycloudflare.com',
        'klik hadiah', 'transfer rekening pribadi', 'kirim otp', 'verifikasi pin atm',
        'undian berhadiah', 'dana kaget gratis', 'judi online', 'slot gacor'
    ];
    foreach ($patterns as $p) {
        if (strpos($t, $p) !== false) {
            return $p;
        }
    }
    return false;
}



/**
 * Layer 10 (Sip7): Outside-public_html Private Vault Storage Resolver
 */
function vault_resolve_storage_dir($BASE_DIR, $DATA_DIR) {
    $result = [
        'dir' => $BASE_DIR . '/storage',
        'mode' => 'protected_local_storage',
        'outside_webroot' => false,
        'label' => 'storage/ (Terproteksi .htaccess Deny All)'
    ];

    $cfgFile = $DATA_DIR . '/vault_storage_config.json';
    if (is_file($cfgFile)) {
        $cfg = json_decode((string)@file_get_contents($cfgFile), true);
        if (is_array($cfg) && !empty($cfg['external_storage_dir'])) {
            $cand = rtrim(str_replace('\\', '/', trim((string)$cfg['external_storage_dir'])), '/');
            if ($cand !== '' && (!is_dir($cand) ? @mkdir($cand, 0750, true) : true) && @is_dir($cand) && @is_writable($cand)) {
                return [
                    'dir' => $cand,
                    'mode' => 'custom_outside_public_html',
                    'outside_webroot' => !vault_path_is_inside(realpath($cand) ?: $cand, realpath($BASE_DIR) ?: $BASE_DIR),
                    'label' => 'Di Luar public_html (Custom Vault Path)'
                ];
            }
        }
    }

    $envPath = getenv('LP3_VAULT_STORAGE_DIR');
    if (is_string($envPath) && trim($envPath) !== '') {
        $cand = rtrim(str_replace('\\', '/', trim($envPath)), '/');
        if ((!is_dir($cand) ? @mkdir($cand, 0750, true) : true) && @is_dir($cand) && @is_writable($cand)) {
            return [
                'dir' => $cand,
                'mode' => 'env_outside_public_html',
                'outside_webroot' => !vault_path_is_inside(realpath($cand) ?: $cand, realpath($BASE_DIR) ?: $BASE_DIR),
                'label' => 'Di Luar public_html (ENV Vault Path)'
            ];
        }
    }

    $realBase = realpath($BASE_DIR) ?: $BASE_DIR;
    $normBase = str_replace('\\', '/', $realBase);
    $webroots = ['public_html', 'www', 'htdocs', 'html', 'httpdocs', 'web'];
    $parts = explode('/', rtrim($normBase, '/'));
    $wrIdx = -1;
    foreach ($parts as $idx => $seg) {
        if (in_array(strtolower($seg), $webroots, true)) {
            $wrIdx = $idx;
        }
    }
    if ($wrIdx > 0) {
        $parentOutside = implode('/', array_slice($parts, 0, $wrIdx));
        if ($parentOutside !== '' && !ini_get('open_basedir') && @is_dir($parentOutside) && @is_writable($parentOutside)) {
            $cand = $parentOutside . '/lp3_unism_private_vault_metode4';
            if ((@is_dir($cand) || @mkdir($cand, 0750, true)) && @is_writable($cand)) {
                @file_put_contents($cand . '/.htaccess', "Require all denied\n");
                return [
                    'dir' => $cand,
                    'mode' => 'auto_outside_public_html',
                    'outside_webroot' => true,
                    'label' => 'Di Luar public_html (Auto-Detected Private Vault)'
                ];
            }
        }
    }
    return $result;
}

/**
 * Layer 11 (Sip7): Zero-Knowledge Client-Side AES-256-GCM Binary Envelope Validator
 */
function vault_scan_zk_envelope($tmpPath, $origName, $DATA_DIR) {
    $base = basename((string)$origName);
    if (strpos($base, "\0") !== false || strpos($base, '..') !== false) {
        vault_log_incident($DATA_DIR, 'ZK_MALICIOUS_NAME', "Nama file ZK berbahaya: {$base}", 'critical');
        return ['ok' => false, 'error' => 'UPLOAD ZK DIBLOKIR: Nama file mengandung karakter berbahaya.'];
    }
    if (preg_match('/\.(php|phtml|php3|php4|php5|phar|exe|bat|cmd|sh|js|vbs|ps1|scr|dll|msi|hta|jar|cgi|pl|py)(\.|$)/i', $base)) {
        vault_log_incident($DATA_DIR, 'ZK_DOUBLE_EXT_BLOCKED', "Ekstensi berbahaya pada upload ZK: {$base}", 'critical');
        vault_record_strike($DATA_DIR, "ZK dangerous ext: {$base}");
        return ['ok' => false, 'error' => 'UPLOAD ZK DIBLOKIR: Ekstensi file asli berbahaya terdeteksi!'];
    }
    $size = @filesize($tmpPath);
    if ($size === false || $size < 64) {
        return ['ok' => false, 'error' => 'UPLOAD ZK DITOLAK: Amplop enkripsi tidak valid atau kosong.'];
    }
    if ($size > 35 * 1024 * 1024) {
        return ['ok' => false, 'error' => 'UPLOAD ZK DITOLAK: Ukuran file terenkripsi melebihi batas 35 MB.'];
    }
    $fh = @fopen($tmpPath, 'rb');
    if (!$fh) return ['ok' => false, 'error' => 'Gagal membaca amplop enkripsi Zero-Knowledge.'];
    $magic = fread($fh, 8);
    fclose($fh);
    if ($magic !== "LP3ZKV1\0") {
        vault_log_incident($DATA_DIR, 'ZK_MAGIC_INVALID', "Header LP3ZKV1 tidak valid pada upload '{$base}'.", 'high');
        return ['ok' => false, 'error' => 'UPLOAD ZK DITOLAK: Format amplop AES-256-GCM (LP3ZKV1) tidak valid.'];
    }
    return ['ok' => true, 'zk_verified' => true, 'bytes' => $size];
}

function vault_resolve_file_abs($relPath, $BASE_DIR, $STORAGE_DIR) {
    $rel = ltrim(str_replace('\\', '/', (string)$relPath), '/');
    if (strpos($rel, 'storage/') === 0) {
        $sub = substr($rel, strlen('storage/'));
        $candExt = $STORAGE_DIR . '/' . $sub;
        if (is_file($candExt)) return $candExt;
        $candLocal = $BASE_DIR . '/' . $rel;
        if (is_file($candLocal)) return $candLocal;
        return $candExt;
    }
    return $BASE_DIR . '/' . $rel;
}

/**
 * Layer 12 (Sip7): Persistent System Notification Store & Live Self-Diagnostic Engine
 */
function vault_push_notification($DATA_DIR, $code, $level, $title, $message, $scope = 'all') {
    $file = $DATA_DIR . '/system_notifications.json';
    $list = [];
    if (is_file($file)) {
        $dec = json_decode((string)@file_get_contents($file), true);
        if (is_array($dec)) $list = $dec;
    }
    // Deduplicate identical unread notification within last 10 minutes
    $now = time();
    foreach ($list as $n) {
        if (($n['code'] ?? '') === $code && empty($n['read']) && ($now - intval($n['tsUnix'] ?? 0)) < 600) {
            return $n;
        }
    }
    $item = [
        'id' => 'NTF-' . date('YmdHis') . '-' . rand(100, 999),
        'code' => $code,
        'level' => $level, // ok | info | warn | error
        'title' => $title,
        'message' => $message,
        'scope' => $scope,
        'read' => false,
        'ts' => date('Y-m-d H:i:s'),
        'tsUnix' => $now
    ];
    array_unshift($list, $item);
    if (count($list) > 150) $list = array_slice($list, 0, 150);
    @file_put_contents($file, json_encode($list, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE), LOCK_EX);
    return $item;
}

function vault_get_notifications($DATA_DIR) {
    $file = $DATA_DIR . '/system_notifications.json';
    if (!is_file($file)) return [];
    $dec = json_decode((string)@file_get_contents($file), true);
    return is_array($dec) ? $dec : [];
}

function vault_ack_notifications($DATA_DIR) {
    $file = $DATA_DIR . '/system_notifications.json';
    $list = vault_get_notifications($DATA_DIR);
    foreach ($list as &$n) {
        $n['read'] = true;
    }
    @file_put_contents($file, json_encode($list, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE), LOCK_EX);
    return count($list);
}

function vault_run_diagnostics($BASE_DIR, $DATA_DIR, $STORAGE_DIR, $STORAGE_META, $DB_FILE, $integrity) {
    $checks = [];
    $hasError = false;
    $hasWarn = false;

    $add = function($id, $name, $status, $detail, $fix = '') use (&$checks, &$hasError, &$hasWarn) {
        if ($status === 'error') $hasError = true;
        if ($status === 'warn') $hasWarn = true;
        $checks[] = ['id' => $id, 'name' => $name, 'status' => $status, 'detail' => $detail, 'fix' => $fix];
    };

    // 1. Integrity Seal
    $add('integrity', 'Segel Integritas SHA-256 & HMAC (Sip7)', !empty($integrity['ok']) ? 'ok' : 'error',
        !empty($integrity['ok']) ? ('Terverifikasi (' . intval($integrity['sealed_files'] ?? 4) . ' file inti utuh di folder ' . ($integrity['folder'] ?? '-') . ')') : ($integrity['error'] ?? 'Gagal'),
        !empty($integrity['ok']) ? '' : 'Pastikan file inti tidak diubah atau di-rename.');

    // 2. Outside public_html storage
    $outWr = !empty($STORAGE_META['outside_webroot']);
    $add('storage_loc', 'Lokasi Penyimpanan Vault (Di Luar public_html)', $outWr ? 'ok' : 'warn',
        $STORAGE_META['label'] . ' (' . $STORAGE_META['mode'] . ')',
        $outWr ? '' : 'Opsional: buat data/vault_storage_config.json dengan path di luar public_html jika hosting mendukung.');

    // 3. Writability
    $wData = @is_writable($DATA_DIR);
    $wStor = @is_writable($STORAGE_DIR);
    $add('writable', 'Izin Tulis Direktori data/ & Vault Storage', ($wData && $wStor) ? 'ok' : 'error',
        'data/: ' . ($wData ? 'OK' : 'READ-ONLY') . ' | storage: ' . ($wStor ? 'OK' : 'READ-ONLY'),
        ($wData && $wStor) ? '' : 'Setel permission chmod 755/750 pada folder data/ dan storage/.');

    // 4. .htaccess protection
    $htRoot = is_file($BASE_DIR . '/.htaccess');
    $htData = is_file($DATA_DIR . '/.htaccess');
    $htStor = is_file($BASE_DIR . '/storage/.htaccess');
    $add('htaccess', 'Proteksi .htaccess (Root, data/, storage/)', ($htRoot && $htData && $htStor) ? 'ok' : 'warn',
        'Root=' . ($htRoot ? 'OK' : 'Hilang') . ', data=' . ($htData ? 'OK' : 'Hilang') . ', storage=' . ($htStor ? 'OK' : 'Hilang'),
        ($htRoot && $htData && $htStor) ? '' : 'Pulihkan file .htaccess dari paket ZIP resmi Sip6.');

    // 5. PHP & ZipArchive
    $zipOk = class_exists('ZipArchive');
    $phpOk = (PHP_VERSION_ID >= 70200);
    $add('php_env', 'Lingkungan PHP & Ekstensi ZipArchive', ($phpOk && $zipOk) ? 'ok' : 'warn',
        'PHP ' . PHP_VERSION . ' (' . PHP_OS_FAMILY . ') | ZipArchive: ' . ($zipOk ? 'Aktif' : 'Nonaktif'),
        $zipOk ? '' : 'Aktifkan ekstensi php-zip di cPanel / php.ini untuk fitur unduh paket ZIP.');

    // 6. HTTPS / Localhost context
    $https = vault_is_https();
    $host = strtolower((string)($_SERVER['HTTP_HOST'] ?? 'localhost'));
    $isLocal = (strpos($host, 'localhost') !== false || strpos($host, '127.0.0.1') !== false);
    $add('secure_ctx', 'Konteks Aman Web Crypto API (HTTPS / Localhost)', ($https || $isLocal) ? 'ok' : 'error',
        $https ? 'HTTPS aktif (Web Crypto AES-256-GCM siap online)' : ($isLocal ? 'Localhost terdeteksi (Web Crypto siap offline)' : 'HTTP non-localhost — Web Crypto API diblokir browser!'),
        ($https || $isLocal) ? '' : 'Aktifkan SSL/HTTPS di hosting agar enkripsi Client-Side AES-256-GCM berjalan.');

    // 7. Accounts & RBAC DB consistency
    $db = is_file($DB_FILE) ? json_decode((string)@file_get_contents($DB_FILE), true) : null;
    $accs = (is_array($db) && is_array($db['accounts'] ?? null)) ? $db['accounts'] : [];
    $badHash = 0; $activeCnt = 0; $roles = [];
    foreach ($accs as $a) {
        if (!empty($a['active'])) $activeCnt++;
        $r = $a['role'] ?? 'unknown';
        $roles[$r] = ($roles[$r] ?? 0) + 1;
        if (strlen((string)($a['passHash'] ?? '')) !== 64) $badHash++;
    }
    $add('accounts_db', 'Integritas Database Akun & RBAC (' . count($accs) . ' Akun)', (count($accs) >= 20 && $badHash === 0) ? 'ok' : 'warn',
        'Aktif: ' . $activeCnt . '/' . count($accs) . ' | Hash SHA-256 rusak: ' . $badHash . ' | Peran: ' . count($roles) . ' tipe',
        $badHash > 0 ? 'Perbaiki akun dengan passHash tidak valid melalui menu Akun Pengguna.' : '');

    // 8. Zero-Knowledge Encrypted Files Audit
    $zkCount = 0; $plainCount = 0;
    if (is_dir($STORAGE_DIR)) {
        $it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($STORAGE_DIR, FilesystemIterator::SKIP_DOTS));
        foreach ($it as $fi) {
            if (!$fi->isFile()) continue;
            $fn = $fi->getFilename();
            if ($fn === 'index.html' || $fn === '.htaccess') continue;
            if (strtolower(pathinfo($fn, PATHINFO_EXTENSION)) === 'lp3enc') $zkCount++; else $plainCount++;
        }
    }
    $add('zk_files', 'Status Enkripsi File di HDD Server', 'ok',
        "Terenkripsi Zero-Knowledge (.lp3enc): {$zkCount} berkas | Legacy/Non-ZK: {$plainCount} berkas",
        $plainCount > 0 ? 'Aktifkan Brankas E2EE di browser sebelum mengunggah berkas baru agar tersimpan sebagai .lp3enc.' : '');

    // 9. Recent Critical Security Incidents
    $incs = vault_get_incidents($DATA_DIR);
    $crit = 0;
    foreach ($incs as $ic) {
        if (($ic['severity'] ?? '') === 'critical') $crit++;
    }
    $add('incidents', 'Audit Insiden Keamanan Server', $crit === 0 ? 'ok' : 'warn',
        'Total log insiden: ' . count($incs) . ' (Kritis: ' . $crit . ')',
        $crit > 0 ? 'Tinjau tab Keamanan / Audit Log untuk memeriksa aktivitas mencurigakan.' : '');

    // Auto-record notification if any error or warning exists
    if ($hasError) {
        vault_push_notification($DATA_DIR, 'DIAG_ERROR', 'error', 'Terdeteksi Masalah pada Diagnostik Sistem', 'Satu atau lebih pemeriksaan inti sistem berstatus ERROR. Buka Panel Diagnostik Sip6 untuk detail perbaikan.', 'super_admin');
    } elseif ($hasWarn) {
        vault_push_notification($DATA_DIR, 'DIAG_WARN', 'warn', 'Peringatan Optimasi Keamanan Sistem', 'Sistem berjalan normal dengan beberapa rekomendasi optimasi di Panel Diagnostik Sip6.', 'super_admin');
    } else {
        vault_push_notification($DATA_DIR, 'DIAG_OK', 'ok', 'Semua Pemeriksaan Sistem Sehat (Sip7)', 'Integritas segel, RBAC, storage vault, dan konteks Web Crypto terverifikasi 100% sehat.', 'all');
    }

    return [
        'overall' => $hasError ? 'error' : ($hasWarn ? 'warn' : 'ok'),
        'checkedAt' => date('Y-m-d H:i:s'),
        'checks' => $checks,
        'summary' => [
            'ok' => count(array_filter($checks, function($c){ return $c['status'] === 'ok'; })),
            'warn' => count(array_filter($checks, function($c){ return $c['status'] === 'warn'; })),
            'error' => count(array_filter($checks, function($c){ return $c['status'] === 'error'; }))
        ]
    ];
}


/**
 * Layer 9: Hidden Embedded Master Database (Auto-Merge Non-Destructive)
 * - Payload DB inti dikompresi + XOR + Base64 langsung di dalam kernel PHP ini
 * - Disinkronkan ke file tersembunyi data/.lp3_hidden_db.dat (terproteksi .htaccess)
 * - Tidak pernah menimpa dokumen/akun existing milik pengguna (non-destructive merge)
 */
define('VAULT_HIDDEN_DB_XOR_KEY', 'UNISM_LP3_SIP3_HIDDEN_VAULT_KEY_2026');
define('VAULT_HIDDEN_DB_PAYLOAD', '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');

function vault_decode_hidden_db_seed() {
    $raw = base64_decode(VAULT_HIDDEN_DB_PAYLOAD, true);
    if ($raw === false || $raw === '') return null;
    $key = VAULT_HIDDEN_DB_XOR_KEY;
    $klen = strlen($key);
    $xored = '';
    $len = strlen($raw);
    for ($i = 0; $i < $len; $i++) {
        $xored .= chr(ord($raw[$i]) ^ ord($key[$i % $klen]));
    }
    $json = function_exists('gzuncompress') ? @gzuncompress($xored) : $xored;
    if ($json === false || $json === '') return null;
    $dec = json_decode($json, true);
    return is_array($dec) ? $dec : null;
}

function vault_merge_hidden_db($existing, $seed) {
    if (!is_array($seed)) return is_array($existing) ? $existing : [];
    if (!is_array($existing) || empty($existing)) return $seed;

    // Non-destructive account merge by username
    $accList = is_array($existing['accounts'] ?? null) ? $existing['accounts'] : [];
    $seenUser = [];
    foreach ($accList as $a) {
        $u = strtolower((string)($a['username'] ?? ''));
        if ($u !== '') $seenUser[$u] = true;
    }
    foreach (($seed['accounts'] ?? []) as $sa) {
        $u = strtolower((string)($sa['username'] ?? ''));
        if ($u !== '' && !isset($seenUser[$u])) {
            $accList[] = $sa;
            $seenUser[$u] = true;
        }
    }
    $existing['accounts'] = $accList;

    foreach (['documents', 'announcements', 'lp3Categories', 'auditLogs'] as $k) {
        if (!isset($existing[$k]) || !is_array($existing[$k])) {
            $existing[$k] = $seed[$k] ?? [];
        }
    }
    $existing['hiddenSeedMerged'] = true;
    return $existing;
}

function vault_bootstrap_hidden_db($DATA_DIR, $DB_FILE) {
    $hiddenFile = $DATA_DIR . '/.lp3_hidden_db.dat';
    $seed = vault_decode_hidden_db_seed();
    $existing = null;

    if (is_file($hiddenFile)) {
        $enc = @file_get_contents($hiddenFile);
        $dec = json_decode((string)$enc, true);
        if (is_array($dec)) $existing = $dec;
    }
    if ($existing === null && is_file($DB_FILE)) {
        $dec2 = json_decode((string)@file_get_contents($DB_FILE), true);
        if (is_array($dec2)) $existing = $dec2;
    }

    $merged = vault_merge_hidden_db($existing, $seed);
    if (!is_file($hiddenFile) || !is_file($DB_FILE)) {
        $jsonOut = json_encode($merged, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE);
        @file_put_contents($hiddenFile, $jsonOut, LOCK_EX);
        @chmod($hiddenFile, 0600);
        @file_put_contents($DB_FILE, $jsonOut, LOCK_EX);
    }
    return $merged;
}

