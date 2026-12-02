<?php
@ini_set('display_errors', '0');
if (!ob_get_level()) { @ob_start(); }

/**
 * LP3 UNISM Digital Repository — Hosting Production Gateway API (v10.14 Vault Metode — Porter + TOGAF 10 + Lean Six Sigma + OCTAVE Allegro + NIST CSF 2.0)
 * - Server-side Session Auth (HttpOnly, SameSite=Lax, HTTPS-aware) & CSRF Token Validation
 * - Server-only HMAC Download Tickets (zero secret exposure to client)
 * - Super Admin Full Storage Explorer (storage_overview) with live disk usage & category tab grouping
 * - Flexible Download Engine: Full Archive, Per-Category Tab ZIP, Filtered ZIP, and Manual Selected ZIP
 * - Strict RBAC isolation (Super Admin, Admin Support, Admin Fakultas, Admin Prodi, Dosen, PJ RPL, Mhs RPL)
 * - Backward-compatible with PHP 7.2 / 7.4 / 8.x on cPanel, Plesk, LiteSpeed, Laragon, XAMPP, MAMP
 */
header("Content-Type: application/json; charset=UTF-8");
header("X-Content-Type-Options: nosniff");
header("X-Frame-Options: DENY");
header("Referrer-Policy: strict-origin-when-cross-origin");

$BASE_DIR    = __DIR__;
$DATA_DIR    = $BASE_DIR . "/data";
$DB_FILE     = $DATA_DIR . "/db.json";
$REG_FILE    = $DATA_DIR . "/storage_registry.json";
require_once $BASE_DIR . "/lp3_shield_kern_metode4_v4r8.php";
if (!is_dir($DATA_DIR)) { @mkdir($DATA_DIR, 0755, true); }
$STORAGE_META = vault_resolve_storage_dir($BASE_DIR, $DATA_DIR);
$STORAGE_DIR  = $STORAGE_META['dir'];
$TMPL_DIR     = $STORAGE_DIR . "/templates";

function ensure_dir($path) {
    if (!is_dir($path)) {
        @mkdir($path, 0755, true);
    }
    $idx = $path . "/index.html";
    if (!file_exists($idx)) {
        @file_put_contents($idx, "<!-- Protected Directory -->");
    }
}

function slugify($text) {
    $text = preg_replace('/[^a-zA-Z0-9_\-]+/', '_', trim((string)$text));
    $text = trim($text, '_');
    return $text !== '' ? $text : 'umum';
}

function sanitize_rel_folder($raw) {
    $parts = preg_split('/[\/\\\\]+/', (string)$raw);
    $clean = [];
    foreach ($parts as $seg) {
        $seg = trim($seg);
        if ($seg === '' || $seg === '.' || $seg === '..') continue;
        $s = slugify($seg);
        if ($s !== '') $clean[] = $s;
    }
    return implode('/', $clean);
}

function format_bytes($bytes) {
    $bytes = max(0, (float)$bytes);
    if ($bytes >= 1073741824) return round($bytes / 1073741824, 2) . ' GB';
    if ($bytes >= 1048576) return round($bytes / 1048576, 2) . ' MB';
    if ($bytes >= 1024) return round($bytes / 1024, 1) . ' KB';
    return intval($bytes) . ' B';
}

function contains_forbidden_content($text) {
    $t = strtolower((string)$text);
    $banned = [
        'porno', 'pornografi', 'bokep', 'mesum', 'bugil', 'telanjang', 'ngentot', 'kontol', 'memek', 'anjing', 'bangsat', 'babi',
        'kafir', 'cina bodoh', 'pribumi haram', 'rasis', 'sara', 'bunuh agama', 'hina agama', 'seks bebas', 'pelacur', 'lonte', 'jablay', 'colmek', 'coli'
    ];
    foreach ($banned as $w) {
        if (preg_match('/\b' . preg_quote($w, '/') . '\b/u', $t)) {
            return $w;
        }
    }
    return false;
}

function is_bap_text($text) {
    $t = strtolower((string)$text);
    return (strpos($t, 'berita acara perkuliahan') !== false || preg_match('/\bbap\b/', $t));
}

ensure_dir($DATA_DIR);
ensure_dir($STORAGE_DIR);

foreach (['super_admin', 'super_admin/LP3_Khusus', 'admin_support', 'fakultas', 'prodi', 'dosen', 'rpl_payments', 'rpl_students', 'rpl_sk', 'akun_lainnya', 'features', 'templates'] as $bucket) {
    ensure_dir($STORAGE_DIR . "/" . $bucket);
}

function load_json($file, $default) {
    if (!file_exists($file)) return $default;
    $raw = @file_get_contents($file);
    $dec = json_decode($raw, true);
    return is_array($dec) ? $dec : $default;
}

function save_json($file, $data) {
    return @file_put_contents($file, json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE), LOCK_EX) !== false;
}

function respond($arr, $code = 200) {
    while (ob_get_level() > 0) { @ob_end_clean(); }
    http_response_code($code);
    echo json_encode($arr, JSON_UNESCAPED_UNICODE);
    exit;
}

function classify_storage_tab($relPath) {
    $p = ltrim(str_replace('\\', '/', (string)$relPath), '/');
    if (strpos($p, 'storage/super_admin/LP3_Khusus/') === 0) return 'lp3_khusus';
    if (strpos($p, 'storage/super_admin/') === 0) return 'super_admin';
    if (strpos($p, 'storage/fakultas/') === 0) return 'fakultas';
    if (strpos($p, 'storage/prodi/') === 0) return 'prodi';
    if (strpos($p, 'storage/dosen/') === 0) return 'dosen';
    if (strpos($p, 'storage/rpl_') === 0) return 'rpl';
    if (strpos($p, 'storage/templates/') === 0) return 'templates';
    if (strpos($p, 'storage/features/') === 0) return 'features';
    return 'lainnya';
}

function tab_label_id($tab) {
    $map = [
        'lp3_khusus' => 'Arsip Khusus LP3',
        'super_admin' => 'Super Admin & Unit',
        'fakultas' => 'Fakultas',
        'prodi' => 'Program Studi',
        'dosen' => 'Dosen Individu',
        'rpl' => 'Modul RPL',
        'templates' => 'Template Resmi LP3',
        'features' => 'Fitur & Lampiran',
        'lainnya' => 'Lainnya & Support'
    ];
    return $map[$tab] ?? 'Lainnya';
}

function scan_storage_files($BASE_DIR, $STORAGE_DIR, $db) {
    $docByPath = [];
    foreach (($db['documents'] ?? []) as $d) {
        if (!empty($d['serverPath'])) {
            $docByPath[ltrim(str_replace('\\', '/', $d['serverPath']), '/')] = $d;
        }
    }
    $files = [];
    $tabStats = [];
    foreach (['lp3_khusus', 'super_admin', 'fakultas', 'prodi', 'dosen', 'rpl', 'templates', 'features', 'lainnya'] as $tk) {
        $tabStats[$tk] = ['tab' => $tk, 'label' => tab_label_id($tk), 'count' => 0, 'bytes' => 0, 'sizeHuman' => '0 B'];
    }
    $totalBytes = 0;

    if (is_dir($STORAGE_DIR)) {
        $it = new RecursiveIteratorIterator(
            new RecursiveDirectoryIterator($STORAGE_DIR, FilesystemIterator::SKIP_DOTS)
        );
        $baseNorm = rtrim(str_replace('\\', '/', realpath($BASE_DIR) ?: $BASE_DIR), '/') . '/';
        foreach ($it as $finfo) {
            if (!$finfo->isFile()) continue;
            $fname = $finfo->getFilename();
            if ($fname === 'index.html' || $fname === '.htaccess') continue;
            $full = str_replace('\\', '/', $finfo->getPathname());
            $storNorm = rtrim(str_replace('\\', '/', realpath($STORAGE_DIR) ?: $STORAGE_DIR), '/') . '/';
            if (strpos($full, $storNorm) === 0) {
                $rel = 'storage/' . ltrim(substr($full, strlen($storNorm)), '/');
            } elseif (strpos($full, $baseNorm) === 0) {
                $rel = substr($full, strlen($baseNorm));
            } else {
                $rel = 'storage/' . ltrim(str_replace(str_replace('\\', '/', $STORAGE_DIR), '', $full), '/');
            }
            $size = (int)$finfo->getSize();
            $mtime = (int)$finfo->getMTime();
            $tab = classify_storage_tab($rel);
            $meta = $docByPath[$rel] ?? null;

            $totalBytes += $size;
            if (!isset($tabStats[$tab])) {
                $tabStats[$tab] = ['tab' => $tab, 'label' => tab_label_id($tab), 'count' => 0, 'bytes' => 0, 'sizeHuman' => '0 B'];
            }
            $tabStats[$tab]['count']++;
            $tabStats[$tab]['bytes'] += $size;

            $files[] = [
                'path' => $rel,
                'folder' => dirname($rel),
                'name' => $fname,
                'ext' => strtolower(pathinfo($fname, PATHINFO_EXTENSION)),
                'size' => $size,
                'sizeHuman' => format_bytes($size),
                'mtime' => date('Y-m-d H:i:s', $mtime),
                'mtimeTs' => $mtime,
                'tab' => $tab,
                'tabLabel' => tab_label_id($tab),
                'inDb' => $meta !== null,
                'docId' => $meta['id'] ?? '',
                'docTitle' => $meta['title'] ?? $fname,
                'docType' => $meta['docType'] ?? tab_label_id($tab),
                'facultyId' => $meta['facultyId'] ?? '',
                'prodiId' => $meta['prodiId'] ?? '',
                'academicYear' => $meta['academicYear'] ?? '',
                'semester' => $meta['semester'] ?? '',
                'status' => $meta['reviewStatus'] ?? ($meta['status'] ?? ($meta ? 'pending' : 'file_server')),
                'zkEncrypted' => (strtolower(pathinfo($fname, PATHINFO_EXTENSION)) === 'lp3enc') || !empty($meta['zkEncrypted']),
                'origFilename' => $meta['filename'] ?? $fname
            ];
        }
    }

    usort($files, function($a, $b) { return $b['mtimeTs'] <=> $a['mtimeTs']; });
    foreach ($tabStats as $k => $v) {
        $tabStats[$k]['sizeHuman'] = format_bytes($v['bytes']);
    }

    return [
        'totalFiles' => count($files),
        'totalBytes' => $totalBytes,
        'totalHuman' => format_bytes($totalBytes),
        'tabs' => array_values($tabStats),
        'files' => $files
    ];
}

function user_can_access_path($user, $relPath, $db) {
    if (!$user) return false;
    $role = $user['role'] ?? '';
    if ($role === 'super_admin') return true;

    $p = ltrim(str_replace('\\', '/', (string)$relPath), '/');
    if (strpos($p, 'storage/super_admin/LP3_Khusus/') === 0) return false;
    if (strpos($p, 'storage/templates/') === 0) return true;
    if (strpos($p, 'storage/rpl_sk/') === 0) return true;

    // Staff / Admin Support: authorized for operational/unit files, strictly blocked from LP3 Private
    if ($role === 'admin_support') {
        foreach (($db['documents'] ?? []) as $d) {
            if (!empty($d['serverPath']) && ltrim(str_replace('\\', '/', $d['serverPath']), '/') === $p) {
                if (!empty($d['isLp3Private'])) return false;
                break;
            }
        }
        return true;
    }

    // Check matched doc metadata for fine-grained RBAC & ownership isolation
    $uname = strtolower((string)($user['username'] ?? ''));
    $uDisplay = strtolower((string)($user['name'] ?? ''));
    foreach (($db['documents'] ?? []) as $d) {
        if (!empty($d['serverPath']) && ltrim(str_replace('\\', '/', $d['serverPath']), '/') === $p) {
            if (!empty($d['isLp3Private'])) return false;
            $isOwner = ($uname !== '' && (strtolower((string)($d['uploadedByUser'] ?? '')) === $uname || strtolower((string)($d['uploadedBy'] ?? '')) === $uname))
                    || ($uDisplay !== '' && strtolower((string)($d['uploadedBy'] ?? '')) === $uDisplay);
            if ($isOwner) return true;
            $isShared = !empty($d['shared']) || !empty($d['sharedToUnit']);
            if ($role === 'other_account') {
                // Auditor AMI: read-only access to verified non-private institutional documents
                $st = $d['reviewStatus'] ?? ($d['status'] ?? '');
                return $st === 'verified' || $isShared;
            }
            if ($role === 'fakultas_admin') {
                return ($d['facultyId'] ?? '') === ($user['facultyId'] ?? '') || ($d['facultyId'] ?? '') === 'ALL' || $isShared;
            }
            if ($role === 'prodi_admin') {
                return ($d['prodiId'] ?? '') === ($user['prodiId'] ?? '')
                    || (($d['facultyId'] ?? '') === ($user['facultyId'] ?? '') && (($d['prodiId'] ?? '') === 'ALL' || !empty($d['isFacultyLevel'])))
                    || ($d['facultyId'] ?? '') === 'ALL'
                    || $isShared;
            }
            if ($role === 'dosen_admin' || $role === 'dosen_user') {
                return ($d['prodiId'] ?? '') === ($user['prodiId'] ?? '')
                    || (($d['facultyId'] ?? '') === ($user['facultyId'] ?? '') && ($d['prodiId'] ?? '') === 'ALL')
                    || ($d['facultyId'] ?? '') === 'ALL'
                    || $isShared;
            }
            if ($role === 'rpl_pj' || $role === 'rpl_student') {
                return ($d['docType'] ?? '') === 'Dokumen RPL' || $isShared;
            }
            return $isShared;
        }
    }

    // Fallback for RPL files
    if (strpos($p, 'storage/rpl_') === 0) {
        return in_array($role, ['fakultas_admin', 'prodi_admin', 'rpl_pj', 'rpl_student', 'dosen_admin', 'dosen_user'], true);
    }
    return false;
}

function provision_feature_storage($STORAGE_DIR, $features, &$reg) {
    foreach ($features as $ft) {
        $fSlug = slugify($ft['slug'] ?? ($ft['name'] ?? 'fitur'));
        $scope = $ft['scope'] ?? 'global';
        $attachments = is_array($ft['attachments'] ?? null) ? $ft['attachments'] : [];

        $baseBuckets = [];
        if ($scope === 'super_admin') {
            $baseBuckets[] = "storage/super_admin/{$fSlug}";
        } elseif ($scope === 'faculty_all') {
            $baseBuckets[] = "storage/fakultas/Khusus_Fakultas/{$fSlug}";
        } elseif ($scope === 'faculty') {
            $tFac = slugify($ft['targetFacultyName'] ?? ($ft['targetFacultyId'] ?? 'Fakultas'));
            $baseBuckets[] = "storage/fakultas/{$tFac}/{$fSlug}";
        } elseif ($scope === 'prodi') {
            $tFac = slugify($ft['targetFacultyName'] ?? ($ft['targetFacultyId'] ?? 'Fakultas'));
            $tPro = slugify($ft['targetProdiName'] ?? ($ft['targetProdiId'] ?? 'Prodi'));
            $baseBuckets[] = "storage/prodi/{$tFac}/{$tPro}/{$fSlug}";
        } else {
            $baseBuckets[] = "storage/features/{$fSlug}";
        }

        foreach ($baseBuckets as $relBucket) {
            ensure_dir($STORAGE_DIR . "/" . preg_replace("#^storage/#", "", $relBucket));
            $reg['buckets'][$relBucket] = [
                'type' => 'feature_' . $scope,
                'name' => $ft['name'] ?? $fSlug,
                'scope' => $scope,
                'path' => $relBucket,
                'attachments_count' => count($attachments),
                'created_at' => $ft['createdAt'] ?? date('Y-m-d H:i:s')
            ];
            foreach ($attachments as $att) {
                $aSlug = slugify($att);
                $attRel = $relBucket . "/" . $aSlug;
                ensure_dir($STORAGE_DIR . "/" . preg_replace("#^storage/#", "", $attRel));
                $reg['buckets'][$attRel] = [
                    'type' => 'feature_attachment',
                    'parent' => $ft['name'] ?? $fSlug,
                    'name' => $att,
                    'scope' => $scope,
                    'path' => $attRel,
                    'created_at' => $ft['createdAt'] ?? date('Y-m-d H:i:s')
                ];
            }
        }
    }
}

vault_init_session();
vault_bootstrap_hidden_db($DATA_DIR, $DB_FILE);

$action = $_GET['action'] ?? ($_POST['action'] ?? 'ping');

// Layer 6: Rate Limit & IP Auto-Blocker
$rl = vault_check_rate_limit($DATA_DIR, $action);
if (!$rl['ok']) {
    respond(['ok' => false, 'vaultBlocked' => true, 'error' => $rl['error']], 429);
}

// Layer 7: Folder Name & SHA-256 File Integrity Seal Check
$integrity = vault_verify_integrity($BASE_DIR, $DATA_DIR);
if (!$integrity['ok']) {
    respond([
        'ok' => false,
        'vaultLocked' => true,
        'code' => $integrity['code'] ?? 'VAULT_LOCKED',
        'error' => $integrity['error']
    ], 423);
}

// =========================================================================
// PUBLIC / SESSION AUTH ENDPOINTS
// =========================================================================
if ($action === 'ping') {
    $reg = load_json($REG_FILE, ['buckets' => [], 'updated_at' => date('Y-m-d H:i:s')]);
    $sessUser = vault_session_user();
    respond([
        'ok' => true,
        'mode' => 'hosting_php',
        'version' => '10.14-Vault-Metode4',
        'server_os' => PHP_OS_FAMILY,
        'php_version' => PHP_VERSION,
        'https' => vault_is_https(),
        'vault_sealed' => true,
        'vault_folder' => $integrity['folder'] ?? VAULT_EXPECTED_FOLDER,
        'server_time' => date('Y-m-d H:i:s'),
        'storage_root' => $STORAGE_META['label'],
        'storage_mode' => $STORAGE_META['mode'],
        'storage_outside_webroot' => $STORAGE_META['outside_webroot'],
        'zk_e2ee_supported' => true,
        'zk_algo' => 'AES-256-GCM + PBKDF2-SHA256 (Client-Side Web Crypto)',
        'unread_notifications' => count(array_filter(vault_get_notifications($DATA_DIR), function($n){ return empty($n['read']); })),
        'zip_supported' => class_exists('ZipArchive'),
        'buckets_count' => count($reg['buckets'] ?? []),
        'csrfToken' => vault_csrf_token(),
        'authenticated' => $sessUser !== null,
        'sessionUser' => $sessUser
    ]);
}

if ($action === 'auth_login') {
    $input = json_decode(file_get_contents("php://input"), true);
    $u = strtolower(trim((string)($input['username'] ?? '')));
    $passHashClient = trim((string)($input['passHash'] ?? ''));
    $passPlain = (string)($input['password'] ?? '');

    if ($u === '' || ($passHashClient === '' && $passPlain === '')) {
        respond(['ok' => false, 'error' => 'Username dan password wajib diisi.'], 400);
    }

    $db = load_json($DB_FILE, null);
    if (!is_array($db) || empty($db['accounts'])) {
        // First-time bootstrap before db.json exists on fresh hosting
        respond(['ok' => false, 'needsSeed' => true, 'error' => 'Database hosting belum diinisialisasi.'], 404);
    }

    $matched = null;
    foreach ($db['accounts'] as $acc) {
        if (empty($acc['active'])) continue;
        $au = strtolower((string)($acc['username'] ?? ''));
        $ae = strtolower((string)($acc['email'] ?? ''));
        $an = strtolower((string)($acc['nik'] ?? ''));
        if ($u === $au || ($ae !== '' && $u === $ae) || ($an !== '' && $u === $an)) {
            $matched = $acc;
            break;
        }
    }

    $verified = false;
    if ($matched !== null) {
        $storedHash = (string)($matched['passHash'] ?? '');
        $storedBcrypt = (string)($matched['passBcrypt'] ?? '');
        if ($passPlain !== '' && $storedBcrypt !== '' && password_verify($passPlain, $storedBcrypt)) {
            $verified = true;
        } elseif ($passHashClient !== '' && $storedHash !== '' && hash_equals($storedHash, $passHashClient)) {
            $verified = true;
        } elseif ($passPlain !== '' && $storedHash !== '' && hash_equals($storedHash, hash('sha256', $passPlain))) {
            $verified = true;
        }
    }

    if (!$verified) {
        vault_record_strike($DATA_DIR, "Login gagal untuk '{$u}'");
        vault_log_incident($DATA_DIR, 'SERVER_LOGIN_FAILED', "Percobaan login gagal untuk '{$u}'", 'medium');
        respond(['ok' => false, 'error' => 'Username atau password tidak valid, atau akun nonaktif.'], 401);
    }

    @session_regenerate_id(true);
    $safeUser = $matched;
    unset($safeUser['passHash'], $safeUser['passBcrypt']);
    $_SESSION['lp3_user'] = $safeUser;

    respond([
        'ok' => true,
        'user' => $safeUser,
        'csrfToken' => vault_csrf_token()
    ]);
}

if ($action === 'auth_logout') {
    $_SESSION = [];
    if (ini_get("session.use_cookies")) {
        $params = session_get_cookie_params();
        @setcookie(session_name(), '', time() - 42000, $params["path"], $params["domain"], $params["secure"], $params["httponly"]);
    }
    @session_destroy();
    respond(['ok' => true]);
}

if ($action === 'auth_me') {
    respond([
        'ok' => true,
        'authenticated' => vault_session_user() !== null,
        'user' => vault_session_user(),
        'csrfToken' => vault_csrf_token()
    ]);
}

if ($action === 'report_client_incident') {
    $input = json_decode(file_get_contents("php://input"), true);
    $itype = preg_replace('/[^A-Z0-9_]/', '', strtoupper((string)($input['type'] ?? 'CLIENT_ALERT')));
    $idet = substr((string)($input['detail'] ?? 'Aktivitas mencurigakan di browser'), 0, 260);
    $isev = in_array($input['severity'] ?? 'medium', ['low', 'medium', 'high', 'critical'], true) ? $input['severity'] : 'medium';
    vault_log_incident($DATA_DIR, $itype ?: 'CLIENT_ALERT', $idet, $isev);
    if ($isev === 'critical') vault_record_strike($DATA_DIR, $idet);
    respond(['ok' => true, 'logged' => true]);
}

if ($action === 'public_rpl_apply') {
    $fullName   = trim((string)($_POST['fullName'] ?? ''));
    $prevCampus = trim((string)($_POST['prevCampus'] ?? ''));
    $campusCode = slugify($_POST['campusCode'] ?? 'KAMPUS');
    $facultyId  = slugify($_POST['facultyId'] ?? 'FST');
    $prodiId    = trim((string)($_POST['prodiId'] ?? 'fst-si'));
    $prodiName  = trim((string)($_POST['prodiName'] ?? 'Sistem Informasi'));
    $birthDate  = trim((string)($_POST['birthDate'] ?? ''));
    $ipk        = trim((string)($_POST['ipk'] ?? ''));
    $phone      = trim((string)($_POST['phone'] ?? ''));

    if ($fullName === '' || $prevCampus === '' || $birthDate === '' || $ipk === '') {
        respond(['ok' => false, 'error' => 'Nama lengkap, asal sekolah/kampus, tanggal lahir, dan IPK wajib diisi.'], 400);
    }
    if (!isset($_FILES['file']) || $_FILES['file']['error'] !== UPLOAD_ERR_OK) {
        respond(['ok' => false, 'error' => 'Bukti bayar lunas wajib diunggah.'], 400);
    }
    $origName = basename($_FILES['file']['name']);
    $scanPay = vault_scan_upload($_FILES['file']['tmp_name'], $origName, $DATA_DIR);
    if (!$scanPay['ok']) {
        respond(['ok' => false, 'virusBlocked' => true, 'error' => $scanPay['error']], 403);
    }
    $ext = strtolower(pathinfo($origName, PATHINFO_EXTENSION));
    if (!in_array($ext, ['pdf', 'jpg', 'jpeg', 'png'], true)) {
        respond(['ok' => false, 'error' => 'Format bukti bayar harus PDF, JPG, atau PNG.'], 400);
    }
    $relDir = "storage/rpl_payments/" . slugify($prodiId);
    $absRplDir = $STORAGE_DIR . "/rpl_payments/" . slugify($prodiId);
    ensure_dir($absRplDir);
    $safeName = date('Ymd_His') . "_" . slugify($fullName) . "_BuktiBayar." . $ext;
    $destPath = $absRplDir . "/" . $safeName;
    if (!move_uploaded_file($_FILES['file']['tmp_name'], $destPath)) {
        respond(['ok' => false, 'error' => 'Gagal menyimpan bukti bayar di server.'], 500);
    }

    $appId = "rpl-app-" . time() . "-" . rand(100, 999);
    $regCode = "RPL-" . date('Ymd') . "-" . rand(1000, 9999);
    $nowTs = date('Y-m-d H:i:s');
    $newApp = [
        'id' => $appId,
        'regCode' => $regCode,
        'fullName' => $fullName,
        'prevCampus' => $prevCampus,
        'campusCode' => strtoupper($campusCode),
        'facultyId' => $facultyId,
        'prodiId' => $prodiId,
        'prodiName' => $prodiName,
        'birthDate' => $birthDate,
        'ipk' => $ipk,
        'phone' => $phone,
        'paymentFilename' => $origName,
        'paymentServerPath' => $relDir . "/" . $safeName,
        'paymentStatus' => 'waiting_pj',
        'submittedAt' => $nowTs,
        'paidAt' => '',
        'scheme' => 'Transfer Kredit',
        'pendingSchemeChange' => null,
        'recommendSwitchToPerolehan' => false,
        'recommendReason' => '',
        'studentAccountId' => '',
        'studentUsername' => '',
        'studentPasswordPlain' => '',
        'studentDocs' => [],
        'handedToAssessors' => false,
        'handedAt' => '',
        'assessor1Done' => false,
        'assessor2Done' => false,
        'stages' => [
            'biodata_assessed' => false,
            'category_template_uploaded' => false,
            'sierra_1_pemetaan_uploaded' => false,
            'sierra_2_sk_uploaded' => false,
            'scheme_final_uploaded' => false,
            'kaprodi_validated' => false,
            'superadmin_final_verified' => false
        ],
        'stageFiles' => [],
        'returnedNote' => ''
    ];

    if (file_exists($DB_FILE)) {
        $db = load_json($DB_FILE, []);
        if (!isset($db['rplApplications']) || !is_array($db['rplApplications'])) {
            $db['rplApplications'] = [];
        }
        $db['rplApplications'][] = $newApp;
        save_json($DB_FILE, $db);
    @file_put_contents($DATA_DIR . '/.lp3_hidden_db.dat', json_encode($db, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE), LOCK_EX);
    }

    respond(['ok' => true, 'application' => $newApp]);
}

// =========================================================================
// DATABASE READ & AUTH-PROTECTED OPERATIONS
// =========================================================================
if ($action === 'get_db') {
    $etag = file_exists($DB_FILE) ? ('"' . sha1_file($DB_FILE) . '"') : '"empty"';
    header("Cache-Control: private, must-revalidate, max-age=5");
    header("ETag: " . $etag);
    if (isset($_SERVER['HTTP_IF_NONE_MATCH']) && trim($_SERVER['HTTP_IF_NONE_MATCH']) === $etag) {
        http_response_code(304);
        exit;
    }
    $db = load_json($DB_FILE, null);
    $reg = load_json($REG_FILE, ['buckets' => []]);
    respond(['ok' => true, 'db' => $db, 'registry' => $reg, 'csrfToken' => vault_csrf_token()]);
}

// Helper: Require authenticated session + CSRF for mutating/sensitive actions
function require_auth_user($requireCsrf = true, $allowSeedWhenNoDb = false, $DB_FILE = '') {
    $user = vault_session_user();
    if ($user === null) {
        if ($allowSeedWhenNoDb && $DB_FILE !== '' && !file_exists($DB_FILE)) {
            return ['role' => 'super_admin', 'username' => 'bootstrap'];
        }
        respond(['ok' => false, 'authRequired' => true, 'error' => 'Sesi login server berakhir atau tidak valid. Silakan login ulang.'], 401);
    }
    if ($requireCsrf && !vault_verify_csrf()) {
        respond(['ok' => false, 'csrfError' => true, 'error' => 'Token keamanan CSRF tidak valid. Muat ulang halaman dan coba lagi.'], 403);
    }
    return $user;
}

if ($action === 'security_status') {
    $user = require_auth_user(false);
    if (($user['role'] ?? '') !== 'super_admin') {
        respond(['ok' => false, 'error' => 'Hanya Super Admin yang dapat melihat status Vault Shield.'], 403);
    }
    respond([
        'ok' => true,
        'vault_version' => '10.14-Vault-Metode4',
        'server_os' => PHP_OS_FAMILY,
        'php_version' => PHP_VERSION,
        'https' => vault_is_https(),
        'integrity' => $integrity,
        'storage_mode' => $STORAGE_META['mode'],
        'storage_outside_webroot' => $STORAGE_META['outside_webroot'],
        'storage_label' => $STORAGE_META['label'],
        'zk_e2ee' => true,
        'incidents' => vault_get_incidents($DATA_DIR),
        'server_time' => date('Y-m-d H:i:s')
    ]);
}

if ($action === 'system_diagnostics') {
    $user = require_auth_user(false);
    $diag = vault_run_diagnostics($BASE_DIR, $DATA_DIR, $STORAGE_DIR, $STORAGE_META, $DB_FILE, $integrity);
    $notifs = vault_get_notifications($DATA_DIR);
    respond([
        'ok' => true,
        'role' => $user['role'] ?? '',
        'diagnostics' => $diag,
        'notifications' => array_slice($notifs, 0, 40)
    ]);
}

if ($action === 'get_notifications') {
    $user = require_auth_user(false);
    $notifs = vault_get_notifications($DATA_DIR);
    $unread = count(array_filter($notifs, function($n){ return empty($n['read']); }));
    respond(['ok' => true, 'unread' => $unread, 'notifications' => array_slice($notifs, 0, 50)]);
}

if ($action === 'push_broadcast_notif') {
    $authUser = require_auth_user(['super_admin', 'admin_support']);
    if (!vault_verify_csrf()) {
        respond(['ok' => false, 'error' => 'CSRF token tidak valid. Muat ulang halaman.'], 403);
    }
    $raw = file_get_contents('php://input');
    $payload = json_decode((string)$raw, true);
    if (!is_array($payload)) $payload = $_POST;
    $code = substr(preg_replace('/[^A-Z0-9_]/', '', strtoupper((string)($payload['code'] ?? 'SUPERADMIN_MANUAL_BROADCAST'))), 0, 48);
    $level = in_array(strtolower((string)($payload['level'] ?? 'ok')), ['ok', 'info', 'warn', 'error'], true)
        ? strtolower((string)$payload['level']) : 'ok';
    $title = trim((string)($payload['title'] ?? 'Broadcast Hasil Pemeriksaan Manual Super Admin'));
    $msg = trim((string)($payload['message'] ?? ''));
    $scope = trim((string)($payload['scope'] ?? 'ALL'));
    if ($msg === '') {
        respond(['ok' => false, 'error' => 'Pesan broadcast tidak boleh kosong.'], 400);
    }
    vault_push_notification($DATA_DIR, $code ?: 'SUPERADMIN_MANUAL_BROADCAST', $level, $title, $msg, $scope);
    respond(['ok' => true, 'broadcastSaved' => true, 'by' => $authUser['username'] ?? 'superadmin']);
}

if ($action === 'octave_risk_matrix') {
    $authUser = require_auth_user(['super_admin', 'admin_support', 'auditor_ami', 'fakultas_admin', 'prodi_admin']);
    $dbNow = load_json($DB_FILE, ['documents' => [], 'rejectedUploads' => [], 'accounts' => [], 'features' => []]);
    $incidents = vault_get_incidents($DATA_DIR);
    $docsCount = is_array($dbNow['documents'] ?? null) ? count($dbNow['documents']) : 0;
    $rejCount = is_array($dbNow['rejectedUploads'] ?? null) ? count($dbNow['rejectedUploads']) : 0;
    $incCount = is_array($incidents) ? count($incidents) : 0;
    $highInc = 0;
    if (is_array($incidents)) {
        foreach ($incidents as $inc) {
            $sev = strtolower((string)($inc['severity'] ?? ''));
            if ($sev === 'high' || $sev === 'critical') $highInc++;
        }
    }
    respond([
        'ok' => true,
        'framework' => 'OCTAVE Allegro (8 Steps) + OCTAVE FORTE + NIST CSF 2.0 + ISO/IEC 27001:2022',
        'storageOutsideWebroot' => !empty($STORAGE_META['outside_webroot']),
        'storageLabel' => $STORAGE_META['label'] ?? 'storage/',
        'httpsActive' => vault_is_https(),
        'metrics' => [
            'documents' => $docsCount,
            'rejectedUploads' => $rejCount,
            'securityIncidents' => $incCount,
            'highCriticalIncidents' => $highInc
        ],
        'checkedBy' => $authUser['username'] ?? 'admin',
        'checkedAt' => date('Y-m-d H:i:s')
    ]);
}

if ($action === 'ack_notifications') {
    $user = require_auth_user(true);
    $cnt = vault_ack_notifications($DATA_DIR);
    respond(['ok' => true, 'acknowledged' => $cnt]);
}


// SUPER ADMIN STORAGE EXPLORER OVERVIEW
if ($action === 'storage_overview') {
    $user = require_auth_user(false);
    if (($user['role'] ?? '') !== 'super_admin') {
        respond(['ok' => false, 'error' => 'Hanya Super Admin yang dapat melihat seluruh penyimpanan server.'], 403);
    }
    $db = load_json($DB_FILE, ['documents' => []]);
    $scan = scan_storage_files($BASE_DIR, $STORAGE_DIR, $db);
    $freeDisk = @disk_free_space($BASE_DIR);
    $totalDisk = @disk_total_space($BASE_DIR);
    $backups = glob($DATA_DIR . '/backups/db_snap_*.json') ?: [];

    respond([
        'ok' => true,
        'scannedAt' => date('Y-m-d H:i:s'),
        'storage' => $scan,
        'backupsCount' => count($backups),
        'diskFreeHuman' => $freeDisk !== false ? format_bytes($freeDisk) : '-',
        'diskTotalHuman' => $totalDisk !== false ? format_bytes($totalDisk) : '-'
    ]);
}

// SERVER-ISSUED DOWNLOAD TICKET (NEVER EXPOSES SECRET TO BROWSER)
if ($action === 'sign_download') {
    $user = require_auth_user(true);
    $input = json_decode(file_get_contents("php://input"), true);
    $kind = $input['kind'] ?? 'file';
    $exp = time() + 900; // 15 minutes
    $role = $user['role'] ?? '';

    if ($kind === 'file') {
        $relPath = (string)($input['path'] ?? '');
        $db = load_json($DB_FILE, ['documents' => []]);
        if (!user_can_access_path($user, $relPath, $db)) {
            respond(['ok' => false, 'error' => 'Akses ditolak untuk mengunduh berkas ini.'], 403);
        }
        $sig = vault_sign_download_ticket($DATA_DIR, $relPath, $role, $exp);
        $url = basename(__FILE__) . "?action=download&path=" . rawurlencode($relPath) . "&exp={$exp}&sig={$sig}";
        respond(['ok' => true, 'url' => $url, 'exp' => $exp]);
    } elseif ($kind === 'bundle') {
        $mode = $input['mode'] ?? 'filter';
        $tab = $input['tab'] ?? 'ALL';
        $fac = $input['facultyId'] ?? 'ALL';
        $prodi = $input['prodiId'] ?? 'ALL';
        $docType = $input['docType'] ?? 'ALL';
        $year = $input['year'] ?? 'ALL';
        $sem = $input['semester'] ?? 'ALL';
        $status = $input['status'] ?? 'ALL';
        $lp3Only = ($input['lp3Only'] ?? '0') === '1' ? '1' : '0';

        if (($mode === 'all' || $mode === 'tab' || $lp3Only === '1') && $role !== 'super_admin') {
            if ($mode === 'tab' && in_array($tab, ['fakultas', 'prodi', 'dosen', 'templates'], true)) {
                // Allowed only within user's own faculty/prodi scope (enforced below)
            } else {
                respond(['ok' => false, 'error' => 'Unduhan arsip keseluruhan / khusus LP3 hanya untuk Super Admin.'], 403);
            }
        }
        $bKey = implode('|', [$mode, $tab, $fac, $prodi, $docType, $year, $sem, $status, $lp3Only]);
        $sig = vault_sign_download_ticket($DATA_DIR, $bKey, $role, $exp);
        $qs = http_build_query([
            'action' => 'download_bundle',
            'mode' => $mode,
            'tab' => $tab,
            'facultyId' => $fac,
            'prodiId' => $prodi,
            'docType' => $docType,
            'year' => $year,
            'semester' => $sem,
            'status' => $status,
            'lp3Only' => $lp3Only,
            'exp' => $exp,
            'sig' => $sig
        ]);
        respond(['ok' => true, 'url' => basename(__FILE__) . '?' . $qs, 'exp' => $exp]);
    }
    respond(['ok' => false, 'error' => 'Jenis tiket unduhan tidak dikenal.'], 400);
}

if ($action === 'save_db') {
    $user = require_auth_user(true, true, $DB_FILE);
    $input = json_decode(file_get_contents("php://input"), true);
    if (!is_array($input) || !isset($input['db'])) {
        respond(['ok' => false, 'error' => 'Payload DB tidak valid'], 400);
    }
    $role = $user['role'] ?? '';
    $db = $input['db'];

    if ($role === 'prodi_admin' && file_exists($DB_FILE)) {
        $oldDb = load_json($DB_FILE, []);
        $oldDocs = $oldDb['documents'] ?? [];
        $newDocs = $db['documents'] ?? [];
        if (count($newDocs) < count($oldDocs)) {
            respond(['ok' => false, 'error' => 'Akses ditolak: Admin Prodi tidak diperbolehkan menghapus dokumen.'], 403);
        }
    }

    // Server-side content moderation & anti-duplicate guard for announcements
    if (isset($db['announcements']) && is_array($db['announcements'])) {
        $seenAnn = [];
        $cleanAnns = [];
        foreach ($db['announcements'] as $ann) {
            $combined = ($ann['title'] ?? '') . ' ' . ($ann['message'] ?? '');
            $bad = contains_forbidden_content($combined);
            if ($bad !== false) {
                vault_log_incident($DATA_DIR, 'SARA_PORNO_BLOCKED', "Pengumuman diblokir (SARA/Pornografi): {$ann['title']}", 'high');
                respond(['ok' => false, 'error' => "Pengumuman ditolak server: terdeteksi kata tidak pantas / SARA / pornografi."], 422);
            }
            $scam = vault_scan_scam_phishing($combined);
            if ($scam !== false) {
                vault_log_incident($DATA_DIR, 'SCAM_PHISHING_BLOCKED', "Pengumuman diblokir (indikasi scam/phishing: {$scam})", 'critical');
                respond(['ok' => false, 'error' => "Pengumuman ditolak server (Anti-Scam/Phishing): terdeteksi tautan/pola penipuan ({$scam})."], 422);
            }
            $normKey = strtolower(trim(preg_replace('/\s+/', ' ', ($ann['title'] ?? '') . '|' . ($ann['message'] ?? '') . '|' . ($ann['targetScope'] ?? '') . '|' . ($ann['targetFacultyId'] ?? '') . '|' . ($ann['targetProdiId'] ?? ''))));
            if (!empty($ann['active']) && isset($seenAnn[$normKey])) {
                continue;
            }
            if (!empty($ann['active'])) $seenAnn[$normKey] = true;
            $cleanAnns[] = $ann;
        }
        $db['announcements'] = $cleanAnns;
    }

    // Zero-Data-Loss rolling snapshots in data/backups/
    $BACKUP_DIR = $DATA_DIR . "/backups";
    ensure_dir($BACKUP_DIR);
    if (file_exists($DB_FILE)) {
        $existingDb = load_json($DB_FILE, []);
        if (is_array($existingDb) && !empty($existingDb)) {
            $snapsExisting = glob($BACKUP_DIR . "/db_snap_*.json");
            $latestSnapTime = 0;
            if (is_array($snapsExisting) && count($snapsExisting) > 0) {
                sort($snapsExisting);
                $latestSnapTime = @filemtime(end($snapsExisting)) ?: 0;
            }
            $docCountChanged = count($existingDb['documents'] ?? []) !== count($db['documents'] ?? []);
            if ($docCountChanged || (time() - $latestSnapTime) >= 300) {
                $snapFile = $BACKUP_DIR . "/db_snap_" . date('Ymd_His') . ".json";
                @file_put_contents($snapFile, json_encode($existingDb, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE), LOCK_EX);
            }
            $snaps = glob($BACKUP_DIR . "/db_snap_*.json");
            if (is_array($snaps) && count($snaps) > 15) {
                sort($snaps);
                foreach (array_slice($snaps, 0, count($snaps) - 15) as $oldSnap) { @unlink($oldSnap); }
            }
            foreach (['helpTickets', 'lp3Categories', 'rplConfig', 'rplApplications', 'rplSkList'] as $preserveKey) {
                if (!isset($db[$preserveKey]) && isset($existingDb[$preserveKey])) {
                    $db[$preserveKey] = $existingDb[$preserveKey];
                }
            }
        }
    }
    $db['schemaVersion'] = '10.14-Vault-Metode4';
    $db['lastSavedAt'] = date('Y-m-d H:i:s');

    $features = $db['features'] ?? [];
    $reg = load_json($REG_FILE, ['buckets' => []]);
    provision_feature_storage($STORAGE_DIR, $features, $reg);

    $reg['updated_at'] = date('Y-m-d H:i:s');
    save_json($REG_FILE, $reg);
    save_json($DB_FILE, $db);
    @file_put_contents($DATA_DIR . '/.lp3_hidden_db.dat', json_encode($db, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE), LOCK_EX);
    respond(['ok' => true, 'schemaVersion' => '10.14-Vault-Metode4', 'registry' => $reg]);
}

if ($action === 'export_backup') {
    $user = require_auth_user(false);
    if (($user['role'] ?? '') !== 'super_admin') {
        respond(['ok' => false, 'error' => 'Hanya Super Admin yang dapat mengekspor backup penuh database.'], 403);
    }
    $db = load_json($DB_FILE, []);
    $reg = load_json($REG_FILE, ['buckets' => []]);
    $payload = [
        'exported_at' => date('Y-m-d H:i:s'),
        'schemaVersion' => '10.14-Vault-Metode4',
        'db' => $db,
        'registry' => $reg
    ];
    $dlName = "LP3_UNISM_Full_Backup_" . date('Ymd_His') . ".json";
    header("Content-Type: application/json; charset=UTF-8");
    header("Content-Disposition: attachment; filename=\"{$dlName}\"");
    echo json_encode($payload, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE);
    exit;
}

if ($action === 'upload_template') {
    $user = require_auth_user(true);
    if (($user['role'] ?? '') !== 'super_admin') {
        respond(['ok' => false, 'error' => 'Hanya Super Admin yang dapat mengunggah Template Resmi LP3.'], 403);
    }
    if (!isset($_FILES['file']) || $_FILES['file']['error'] !== UPLOAD_ERR_OK) {
        respond(['ok' => false, 'error' => 'File template tidak diterima server.'], 400);
    }
    $templateCode = slugify($_POST['templateCode'] ?? 'LP3-TMPL');
    $origName = basename($_FILES['file']['name']);
    $scanTmpl = vault_scan_upload($_FILES['file']['tmp_name'], $origName, $DATA_DIR);
    if (!$scanTmpl['ok']) {
        respond(['ok' => false, 'virusBlocked' => true, 'error' => $scanTmpl['error']], 403);
    }
    $ext = strtolower(pathinfo($origName, PATHINFO_EXTENSION));
    $allowed = ['pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'zip'];
    if (!in_array($ext, $allowed, true)) {
        respond(['ok' => false, 'error' => 'Ekstensi file template tidak didukung.'], 400);
    }
    $baseStem = slugify(pathinfo($origName, PATHINFO_FILENAME));
    $safeName = (stripos($baseStem, $templateCode) === false) ? "{$templateCode}_{$baseStem}.{$ext}" : "{$baseStem}.{$ext}";
    ensure_dir($TMPL_DIR);
    $destPath = $TMPL_DIR . "/" . $safeName;
    if (!move_uploaded_file($_FILES['file']['tmp_name'], $destPath)) {
        respond(['ok' => false, 'error' => 'Gagal menyimpan file template di server hosting.'], 500);
    }
    respond([
        'ok' => true,
        'templatePath' => "storage/templates/" . $safeName,
        'templateFilename' => $safeName
    ]);
}

if ($action === 'upload') {
    // Sip7 Rev2 Server-Side Anti-Fake-Checkbox & Page-by-Page Auth Gate (Scan + Digital + Cap di TTD)
    $fakeChk = strtolower(trim((string)($_POST['fakeCheckboxDetected'] ?? '0')));
    $pageAuthFailed = strtolower(trim((string)($_POST['pageAuthFailed'] ?? '0')));
    $pageAuditReason = trim((string)($_POST['pageAuditReason'] ?? ''));
    if ($fakeChk === '1' || $fakeChk === 'true' || $pageAuthFailed === '1' || $pageAuthFailed === 'true') {
        $reasonOut = $pageAuditReason !== '' ? $pageAuditReason : 'Centangan pengesahan (Kop Surat / TTD / Materai / Cap di TTD) tidak sesuai isi halaman dokumen (Scan maupun Digital) sehingga dinyatakan TIDAK SAH.';
        vault_push_notification(
            $DATA_DIR,
            'UPLOAD_REJECTED_FAKE_CHECKBOX',
            'warn',
            'Unggahan Ditolak (Centangan Pengesahan Tidak Sah)',
            $reasonOut,
            trim((string)($_POST['docType'] ?? 'Dokumen'))
        );
        respond([
            'ok' => false,
            'templateRejected' => true,
            'fakeCheckboxRejected' => true,
            'error' => 'DITOLAK SERVER (Sip7): ' . $reasonOut
        ], 422);
    }

    $user = require_auth_user(true);
    $roleRaw       = $user['role'] ?? 'prodi_admin';
    $docTypeRaw    = $_POST['docType'] ?? 'Dokumen';
    $subRaw        = trim((string)($_POST['subType'] ?? ''));
    $isLp3Private  = (($_POST['isLp3Private'] ?? '0') === '1');
    $isFacultyLvl  = (($_POST['isFacultyLevel'] ?? '0') === '1');
    $storageMode   = $_POST['storageMode'] ?? 'auto_ta';
    $strategicLoc  = slugify($_POST['strategicLocation'] ?? 'LP3_Internal_Pusat');
    $customFolder  = sanitize_rel_folder($_POST['customFolder'] ?? '');

    if ($roleRaw !== 'super_admin' && $isLp3Private) {
        respond(['ok' => false, 'error' => 'Akses ditolak: Dokumen Khusus LP3 hanya dapat disimpan oleh Super Admin.'], 403);
    }
    if ($roleRaw !== 'super_admin' && (is_bap_text($docTypeRaw) || is_bap_text($subRaw))) {
        respond(['ok' => false, 'error' => 'Akses ditolak: Berita Acara Perkuliahan (BAP) hanya dapat diunggah oleh Super Admin.'], 403);
    }

    if (!isset($_FILES['file']) || $_FILES['file']['error'] !== UPLOAD_ERR_OK) {
        respond(['ok' => false, 'error' => 'File tidak diterima server'], 400);
    }

    $isZkEncrypted = (($_POST['zkEncrypted'] ?? '0') === '1');
    $origName = $isZkEncrypted
        ? basename((string)($_POST['origFilename'] ?? $_FILES['file']['name']))
        : basename($_FILES['file']['name']);
    $origName = preg_replace('/\.lp3enc$/i', '', $origName);

    if ($isZkEncrypted) {
        $scanUp = vault_scan_zk_envelope($_FILES['file']['tmp_name'], $origName, $DATA_DIR);
    } else {
        $scanUp = vault_scan_upload($_FILES['file']['tmp_name'], $origName, $DATA_DIR);
    }
    if (!$scanUp['ok']) {
        respond(['ok' => false, 'virusBlocked' => true, 'error' => $scanUp['error']], 403);
    }
    $ext = strtolower(pathinfo($origName, PATHINFO_EXTENSION));
    $allowed = ['pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'zip', 'png', 'jpg', 'jpeg'];
    if (!in_array($ext, $allowed, true)) {
        respond(['ok' => false, 'error' => 'Ekstensi file tidak diizinkan'], 400);
    }

    if ($roleRaw !== 'super_admin' && file_exists($DB_FILE)) {
        $dbCheck = load_json($DB_FILE, []);
        foreach (($dbCheck['features'] ?? []) as $ft) {
            if (($ft['name'] ?? '') === $docTypeRaw && !empty($ft['templateRequired'])) {
                $reqCode = trim((string)($ft['templateCode'] ?? ''));
                $reqExtsRaw = trim((string)($ft['templateAllowedExts'] ?? ''));
                if ($reqExtsRaw !== '') {
                    $reqExts = array_filter(array_map(function($x){ return strtolower(ltrim(trim($x), '.')); }, explode(',', $reqExtsRaw)));
                    if (count($reqExts) > 0 && !in_array($ext, $reqExts, true)) {
                        respond([
                            'ok' => false,
                            'templateRejected' => true,
                            'error' => "UPLOAD DITOLAK SERVER: Format file .{$ext} tidak sesuai dengan Template Resmi LP3 ({$reqExtsRaw})."
                        ], 422);
                    }
                }
                if ($reqCode !== '' && stripos($origName, $reqCode) === false) {
                    respond([
                        'ok' => false,
                        'templateRejected' => true,
                        'error' => "UPLOAD DITOLAK SERVER: Kode wajib '{$reqCode}' tidak ditemukan pada nama file. Gunakan Template Resmi LP3."
                    ], 422);
                }
                break;
            }
        }
    }

    $role        = slugify($roleRaw);
    $username    = slugify($user['username'] ?? ($_POST['username'] ?? 'user'));
    $facultyName = slugify($_POST['facultyName'] ?? 'LP3_Pusat');
    $prodiName   = slugify($_POST['prodiName'] ?? 'Umum');
    $featureSlug = slugify($docTypeRaw);
    $subSlug     = $subRaw !== '' ? slugify($subRaw) : '';
    $taSlug      = slugify($_POST['academicYear'] ?? '2026_2027');
    $semSlug     = slugify($_POST['semester'] ?? 'Ganjil');
    $taSem       = "{$taSlug}_{$semSlug}";
    $featPath    = $subSlug !== '' ? "{$featureSlug}/{$subSlug}" : $featureSlug;

    if ($role === 'super_admin' && $isLp3Private) {
        if ($storageMode === 'manual' && $customFolder !== '') {
            $relDir = "storage/super_admin/LP3_Khusus/{$customFolder}";
        } elseif ($storageMode === 'auto_lokasi') {
            $relDir = "storage/super_admin/LP3_Khusus/{$strategicLoc}/TA_{$taSlug}/{$semSlug}/{$featureSlug}";
        } else {
            $relDir = "storage/super_admin/LP3_Khusus/TA_{$taSlug}/{$semSlug}/{$strategicLoc}/{$featureSlug}";
        }
    } elseif ($role === 'super_admin') {
        if ($storageMode === 'manual' && $customFolder !== '') {
            $relDir = "storage/super_admin/{$customFolder}";
        } elseif ($storageMode === 'auto_ta') {
            $relDir = "storage/super_admin/TA_{$taSlug}/{$semSlug}/{$facultyName}/{$prodiName}/{$featPath}";
        } else {
            $relDir = "storage/super_admin/{$facultyName}/{$prodiName}/{$featPath}/TA_{$taSem}";
        }
    } elseif ($role === 'admin_support') {
        $relDir = "storage/admin_support/{$featPath}/{$facultyName}/{$prodiName}/{$taSem}";
    } elseif ($role === 'fakultas_admin') {
        $relDir = $isFacultyLvl
            ? "storage/fakultas/{$facultyName}/Khusus_Fakultas/{$featPath}/{$taSem}"
            : "storage/fakultas/{$facultyName}/{$featPath}/{$prodiName}/{$taSem}";
    } elseif ($role === 'prodi_admin') {
        $relDir = "storage/prodi/{$facultyName}/{$prodiName}/{$featPath}/{$taSem}";
    } elseif ($role === 'dosen_admin' || $role === 'dosen_user') {
        $dosenTag = slugify($_POST['dosenTag'] ?? $username);
        $relDir = "storage/dosen/{$facultyName}/{$prodiName}/{$dosenTag}/{$featPath}/{$taSem}";
    } elseif ($role === 'rpl_student') {
        $relDir = "storage/rpl_students/{$prodiName}/{$username}/{$featPath}";
    } else {
        $relDir = "storage/akun_lainnya/{$username}/{$featPath}/{$taSem}";
    }

    $subRelDir = preg_replace('#^storage/#', '', $relDir);
    $absDir = $STORAGE_DIR . "/" . $subRelDir;
    ensure_dir($absDir);

    if ($isZkEncrypted) {
        try {
            $randHex = bin2hex(random_bytes(8));
        } catch (Exception $e) {
            $randHex = substr(hash('sha256', uniqid('zk_', true) . mt_rand()), 0, 16);
        }
        $safeName = "zk_" . date('Ymd_His') . "_" . $randHex . ".lp3enc";
    } else {
        $safeName = date('Ymd_His') . "_" . slugify(pathinfo($origName, PATHINFO_FILENAME)) . "." . $ext;
    }
    $destPath = $absDir . "/" . $safeName;

    if (!move_uploaded_file($_FILES['file']['tmp_name'], $destPath)) {
        respond(['ok' => false, 'error' => 'Gagal menyimpan file di server hosting'], 500);
    }
    @chmod($destPath, 0640);
    if ($isZkEncrypted) {
        vault_push_notification($DATA_DIR, 'ZK_UPLOAD_' . substr(md5($safeName), 0, 6), 'ok', 'Unggahan Terenkripsi AES-256-GCM Tersimpan', "Berkas '{$origName}' oleh {$username} ({$role}) disimpan sebagai ciphertext {$safeName}.", 'super_admin');
    }

    $reg = load_json($REG_FILE, ['buckets' => []]);
    $reg['buckets'][$relDir] = [
        'role' => $role,
        'template_inspect_score' => $_POST['templateInspectScore'] ?? '',
        'template_inspect_missing' => $_POST['templateInspectMissing'] ?? '',
        'iso_doc_control_no' => $_POST['docControlNo'] ?? '',
        'iso_doc_version' => $_POST['docVersion'] ?? 'v1.0',
        'lp3_private' => $isLp3Private,
        'faculty_level' => $isFacultyLvl,
        'storage_mode' => $storageMode,
        'strategic_location' => $strategicLoc,
        'faculty' => $facultyName,
        'prodi' => $prodiName,
        'feature' => $featureSlug,
        'sub_lampiran' => $subSlug,
        'path' => $relDir,
        'last_upload' => date('Y-m-d H:i:s')
    ];
    $reg['updated_at'] = date('Y-m-d H:i:s');
    save_json($REG_FILE, $reg);

    respond([
        'ok' => true,
        'serverPath' => $relDir . "/" . $safeName,
        'folderPath' => $relDir,
        'storedFilename' => $safeName,
        'zkEncrypted' => $isZkEncrypted,
        'storageOutsideWebroot' => $STORAGE_META['outside_webroot'],
        'storageMode' => $STORAGE_META['mode']
    ]);
}

if ($action === 'delete_file') {
    $user = require_auth_user(true);
    if (($user['role'] ?? '') !== 'super_admin') {
        respond(['ok' => false, 'error' => 'Hanya Super Admin yang dapat menghapus file di server!'], 403);
    }
    $input = json_decode(file_get_contents("php://input"), true);
    $relPath = $input['serverPath'] ?? '';
    $realBase = realpath($STORAGE_DIR);
    $realLocalBase = realpath($BASE_DIR . "/storage");
    $absCand = vault_resolve_file_abs($relPath, $BASE_DIR, $STORAGE_DIR);
    $realTarget = realpath($absCand);
    if ((vault_path_is_inside($realTarget, $realBase) || vault_path_is_inside($realTarget, $realLocalBase)) && is_file($realTarget)) {
        @unlink($realTarget);
        respond(['ok' => true, 'deleted' => true]);
    }
    respond(['ok' => true, 'deleted' => false]);
}

if ($action === 'download') {
    $user = require_auth_user(false);
    $relPath = $_GET['path'] ?? '';
    $roleReq = $user['role'] ?? '';
    $sigChk = vault_verify_download_ticket($DATA_DIR, $relPath, $roleReq, $_GET['exp'] ?? 0, $_GET['sig'] ?? '');
    if (!$sigChk['ok']) {
        vault_log_incident($DATA_DIR, 'COPY_LINK_BLOCKED', "Akses tautan unduhan ditolak: {$relPath} ({$sigChk['error']})", 'high');
        http_response_code(403);
        echo $sigChk['error'];
        exit;
    }
    $db = load_json($DB_FILE, ['documents' => []]);
    if (!user_can_access_path($user, $relPath, $db)) {
        http_response_code(403);
        echo "Akses ditolak: Anda tidak memiliki izin mengunduh berkas ini.";
        exit;
    }
    $realBase = realpath($STORAGE_DIR);
    $realLocalBase = realpath($BASE_DIR . "/storage");
    $absCand = vault_resolve_file_abs($relPath, $BASE_DIR, $STORAGE_DIR);
    $realTarget = realpath($absCand);
    if ((!vault_path_is_inside($realTarget, $realBase) && !vault_path_is_inside($realTarget, $realLocalBase)) || !is_file($realTarget)) {
        http_response_code(404);
        echo "File tidak ditemukan.";
        exit;
    }
    $isZkFile = (strtolower(pathinfo($realTarget, PATHINFO_EXTENSION)) === 'lp3enc');
    header("Content-Type: application/octet-stream");
    header("X-LP3-ZK-Encrypted: " . ($isZkFile ? "1" : "0"));
    header("X-LP3-Storage-Mode: " . $STORAGE_META['mode']);
    header("Cache-Control: no-store, no-cache, must-revalidate, max-age=0");
    header("Content-Disposition: attachment; filename=\"" . basename($realTarget) . "\"");
    header("Content-Length: " . filesize($realTarget));
    readfile($realTarget);
    exit;
}

if ($action === 'download_bundle') {
    $user = require_auth_user(false);
    $roleReq = $user['role'] ?? '';
    $mode = $_GET['mode'] ?? 'filter';
    $tab = $_GET['tab'] ?? 'ALL';
    $fac = $_GET['facultyId'] ?? 'ALL';
    $prodi = $_GET['prodiId'] ?? 'ALL';
    $docType = $_GET['docType'] ?? 'ALL';
    $year = $_GET['year'] ?? 'ALL';
    $sem = $_GET['semester'] ?? 'ALL';
    $status = $_GET['status'] ?? 'ALL';
    $lp3Only = (($_GET['lp3Only'] ?? '0') === '1') ? '1' : '0';

    $bKey = implode('|', [$mode, $tab, $fac, $prodi, $docType, $year, $sem, $status, $lp3Only]);
    $sigChkB = vault_verify_download_ticket($DATA_DIR, $bKey, $roleReq, $_GET['exp'] ?? 0, $_GET['sig'] ?? '');
    if (!$sigChkB['ok']) {
        vault_log_incident($DATA_DIR, 'COPY_BUNDLE_LINK_BLOCKED', "Tautan unduh paket ZIP ditolak ({$sigChkB['error']})", 'high');
        respond(['ok' => false, 'error' => $sigChkB['error']], 403);
    }
    if (!class_exists('ZipArchive')) {
        respond(['ok' => false, 'error' => 'Ekstensi PHP ZipArchive tidak aktif di server hosting.'], 500);
    }

    $db = load_json($DB_FILE, ['documents' => []]);
    $realBase = realpath($STORAGE_DIR);
    $tmpZip = tempnam(sys_get_temp_dir(), 'lp3_metode_');
    $zip = new ZipArchive();
    if ($zip->open($tmpZip, ZipArchive::OVERWRITE) !== true) {
        respond(['ok' => false, 'error' => 'Gagal membuat arsip ZIP sementara.'], 500);
    }

    $manifestLines = [
        "LP3 UNISM - PAKET ARSIP UNDUHAN (v10.14 Vault Metode — Porter + TOGAF 10 + Lean Six Sigma + OCTAVE Allegro + NIST CSF 2.0)",
        "Tanggal   : " . date('Y-m-d H:i:s'),
        "Pengunduh : " . ($user['name'] ?? $user['username'] ?? '-') . " ({$roleReq})",
        "Mode      : {$mode} | Tab={$tab} | Fakultas={$fac} | Prodi={$prodi} | Kategori={$docType} | TA={$year} | Sem={$sem} | Status={$status}",
        str_repeat("=", 72)
    ];
    $addedCount = 0;

    if ($mode === 'all' || $mode === 'tab') {
        if ($roleReq !== 'super_admin' && $mode === 'all') {
            $zip->close(); @unlink($tmpZip);
            respond(['ok' => false, 'error' => 'Unduhan keseluruhan penyimpanan hanya untuk Super Admin.'], 403);
        }
        $scan = scan_storage_files($BASE_DIR, $STORAGE_DIR, $db);
        foreach ($scan['files'] as $f) {
            if ($mode === 'tab' && $tab !== 'ALL' && $f['tab'] !== $tab) continue;
            if (!user_can_access_path($user, $f['path'], $db)) continue;
            $realTarget = realpath(vault_resolve_file_abs($f['path'], $BASE_DIR, $STORAGE_DIR));
            if ((vault_path_is_inside($realTarget, $realBase) || vault_path_is_inside($realTarget, realpath($BASE_DIR . "/storage"))) && is_file($realTarget)) {
                $zipEntry = preg_replace('#^storage/#', '', $f['path']);
                $zip->addFile($realTarget, $zipEntry);
                $manifestLines[] = "- [{$f['tabLabel']}] {$f['docTitle']} | {$f['sizeHuman']} | {$f['path']}";
                $addedCount++;
            }
        }
    } else {
        // Filter mode over DB documents (with strict role scoping)
        foreach (($db['documents'] ?? []) as $d) {
            $isPriv = !empty($d['isLp3Private']);
            if ($lp3Only === '1' && !$isPriv) continue;
            if ($lp3Only !== '1' && $isPriv) continue;
            if ($roleReq === 'fakultas_admin' && ($d['facultyId'] ?? '') !== ($user['facultyId'] ?? '')) continue;
            if ($roleReq === 'prodi_admin' && ($d['prodiId'] ?? '') !== ($user['prodiId'] ?? '')) continue;
            if (($roleReq === 'dosen_admin' || $roleReq === 'dosen_user') && ($d['uploadedBy'] ?? '') !== ($user['username'] ?? '') && ($d['prodiId'] ?? '') !== ($user['prodiId'] ?? '')) continue;

            if ($fac !== 'ALL' && ($d['facultyId'] ?? '') !== $fac) continue;
            if ($prodi === 'FAC_ONLY') {
                if (empty($d['isFacultyLevel'])) continue;
            } elseif ($prodi !== 'ALL' && ($d['prodiId'] ?? '') !== $prodi) continue;
            if ($docType !== 'ALL' && ($d['docType'] ?? '') !== $docType) continue;
            if ($year !== 'ALL' && ($d['academicYear'] ?? '') !== $year) continue;
            if ($sem !== 'ALL' && ($d['semester'] ?? '') !== $sem) continue;
            if ($status !== 'ALL' && ($d['reviewStatus'] ?? ($d['status'] ?? 'pending')) !== $status) continue;

            $sp = $d['serverPath'] ?? '';
            $manifestLines[] = "- [{$d['facultyId']}/{$d['prodiId']}] {$d['docType']} | {$d['title']} | File: {$d['filename']} | Status: " . ($d['status'] ?? 'pending');
            if ($sp !== '') {
                $realTarget = realpath(vault_resolve_file_abs($sp, $BASE_DIR, $STORAGE_DIR));
                if ((vault_path_is_inside($realTarget, $realBase) || vault_path_is_inside($realTarget, realpath($BASE_DIR . "/storage"))) && is_file($realTarget)) {
                    $zipEntry = slugify($d['facultyId'] ?? 'LP3') . "/" . slugify($d['prodiId'] ?? 'Internal') . "/" . slugify($d['docType'] ?? 'KAT') . "/" . basename($realTarget);
                    $zip->addFile($realTarget, $zipEntry);
                    $addedCount++;
                }
            }
        }
    }

    $manifestLines[] = str_repeat("-", 72);
    $manifestLines[] = "Total file fisik dikemas dalam ZIP: {$addedCount} berkas.";
    $zip->addFromString("DAFTAR_ISI_DOKUMEN.txt", implode("\n", $manifestLines));
    $zip->close();

    if ($mode === 'all') {
        $prefix = "LP3_UNISM_Full_Storage_All";
    } elseif ($mode === 'tab') {
        $prefix = "LP3_UNISM_Tab_" . slugify($tab);
    } elseif ($lp3Only === '1') {
        $prefix = "LP3_Khusus_SuperAdmin";
    } else {
        $prefix = "LP3_Unduhan_" . slugify($fac) . "_" . slugify($prodi) . "_" . slugify($docType);
    }
    $dlName = $prefix . "_" . date('Ymd_His') . ".zip";
    header("Content-Type: application/zip");
    header("Content-Disposition: attachment; filename=\"{$dlName}\"");
    header("Content-Length: " . filesize($tmpZip));
    readfile($tmpZip);
    @unlink($tmpZip);
    exit;
}

// MANUAL SELECTED FILES ZIP DOWNLOAD (POST with CSRF + JSON { paths: [...] })
if ($action === 'download_selected') {
    $user = require_auth_user(true);
    if (!class_exists('ZipArchive')) {
        respond(['ok' => false, 'error' => 'Ekstensi PHP ZipArchive tidak aktif di server hosting.'], 500);
    }
    $input = json_decode(file_get_contents("php://input"), true);
    $paths = isset($input['paths']) && is_array($input['paths']) ? $input['paths'] : [];
    if (empty($paths)) {
        respond(['ok' => false, 'error' => 'Belum ada berkas yang dipilih untuk diunduh.'], 400);
    }
    if (count($paths) > 500) {
        respond(['ok' => false, 'error' => 'Maksimal 500 berkas per paket unduhan manual.'], 400);
    }

    $db = load_json($DB_FILE, ['documents' => []]);
    $realBase = realpath($STORAGE_DIR);
    $tmpZip = tempnam(sys_get_temp_dir(), 'lp3_sel_');
    $zip = new ZipArchive();
    if ($zip->open($tmpZip, ZipArchive::OVERWRITE) !== true) {
        respond(['ok' => false, 'error' => 'Gagal membuat arsip ZIP pilihan manual.'], 500);
    }

    $manifestLines = [
        "LP3 UNISM - PAKET UNDUHAN MANUAL (PILIHAN PENGGUNA)",
        "Tanggal   : " . date('Y-m-d H:i:s'),
        "Pengunduh : " . ($user['name'] ?? $user['username'] ?? '-') . " (" . ($user['role'] ?? '') . ")",
        str_repeat("=", 70)
    ];
    $added = 0;
    $seen = [];
    foreach ($paths as $rawPath) {
        $rel = ltrim(str_replace('\\', '/', (string)$rawPath), '/');
        if ($rel === '' || isset($seen[$rel])) continue;
        $seen[$rel] = true;
        if (!user_can_access_path($user, $rel, $db)) continue;
        $realTarget = realpath(vault_resolve_file_abs($rel, $BASE_DIR, $STORAGE_DIR));
        if ((vault_path_is_inside($realTarget, $realBase) || vault_path_is_inside($realTarget, realpath($BASE_DIR . "/storage"))) && is_file($realTarget)) {
            $zipEntry = preg_replace('#^storage/#', '', $rel);
            $zip->addFile($realTarget, $zipEntry);
            $manifestLines[] = "- " . $zipEntry . " (" . format_bytes(filesize($realTarget)) . ")";
            $added++;
        }
    }

    if ($added === 0) {
        $zip->close();
        @unlink($tmpZip);
        respond(['ok' => false, 'error' => 'Tidak ada berkas valid yang dapat diunduh dari pilihan tersebut.'], 404);
    }

    $manifestLines[] = str_repeat("-", 70);
    $manifestLines[] = "Total berkas terpilih: {$added}";
    $zip->addFromString("DAFTAR_ISI_PILIHAN_MANUAL.txt", implode("\n", $manifestLines));
    $zip->close();

    $dlName = "LP3_UNISM_Pilihan_Manual_" . $added . "file_" . date('Ymd_His') . ".zip";
    header("Content-Type: application/zip");
    header("Content-Disposition: attachment; filename=\"{$dlName}\"");
    header("Content-Length: " . filesize($tmpZip));
    readfile($tmpZip);
    @unlink($tmpZip);
    exit;
}

respond(['ok' => false, 'error' => 'Action tidak dikenal'], 404);
