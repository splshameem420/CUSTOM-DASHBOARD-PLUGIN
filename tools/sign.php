<?php
// pre-commit hook এই স্ক্রিপ্ট চালায়। সরাসরি চালানোর দরকার নেই।

// এই তালিকা wpmc-updater.php এর wpmc_get_plugin_files_to_sync() এর সাথে মিলতে হবে
$files = [
    'wordpress-control-panel-plugin.php',
    'wpmc-updater.php',
];

if (!function_exists('sodium_crypto_sign_detached')) {
    fwrite(STDERR, "sodium extension চালু নেই।\n");
    exit(1);
}

$home    = getenv('HOME') ?: getenv('USERPROFILE');
$keyfile = getenv('WPMC_SIGN_KEY') ?: $home . DIRECTORY_SEPARATOR . '.wpmc' . DIRECTORY_SEPARATOR . 'secret.key';
if (!is_readable($keyfile)) {
    fwrite(STDERR, "Secret key পাওয়া যায়নি: $keyfile (আগে php tools\\keygen.php চালান)\n");
    exit(1);
}
$sk = sodium_hex2bin(trim(file_get_contents($keyfile)));

// commit এ যে ভার্সন যাবে (staged/index), সেটাই পড়া হয়।
// এতে Windows এর CRLF সমস্যা হয় না, GitHub এ যা থাকবে হুবহু তারই hash হয়।
function git_show_index($path) {
    $proc = proc_open(
        ['git', 'show', ':' . $path],
        [1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
        $pipes
    );
    if (!is_resource($proc)) return null;
    $out = stream_get_contents($pipes[1]);
    stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    $rc = proc_close($proc);
    return ($rc === 0 && $out !== '') ? $out : null;
}

$manifest = ['built_at' => time(), 'files' => []];

foreach ($files as $f) {
    $content = git_show_index($f);
    if ($content === null) {
        fwrite(STDERR, "ফাইল staged/tracked নেই: $f (git add করুন)\n");
        exit(1);
    }

    // PHP syntax check
    $tmp = tempnam(sys_get_temp_dir(), 'wpmc');
    file_put_contents($tmp, $content);
    $out = [];
    exec(escapeshellarg(PHP_BINARY) . ' -l ' . escapeshellarg($tmp) . ' 2>&1', $out, $rc);
    @unlink($tmp);
    if ($rc !== 0) {
        fwrite(STDERR, "Syntax error in $f:\n" . implode("\n", $out) . "\n");
        exit(1);
    }

    $manifest['files'][$f] = hash('sha256', $content);
}

$json = json_encode($manifest, JSON_UNESCAPED_SLASHES);
$sig  = sodium_bin2hex(sodium_crypto_sign_detached($json, $sk));

file_put_contents('manifest.json', $json);
file_put_contents('manifest.sig', $sig);

echo "Signed OK (" . count($files) . " files)\n";