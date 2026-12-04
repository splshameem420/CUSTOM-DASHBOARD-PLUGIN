<?php
// একবারই চালান: php tools\keygen.php
if (!function_exists('sodium_crypto_sign_keypair')) {
    fwrite(STDERR, "sodium extension চালু নেই। php.ini তে extension=sodium আনকমেন্ট করুন।\n");
    exit(1);
}

$home = getenv('HOME') ?: getenv('USERPROFILE');
$dir  = $home . DIRECTORY_SEPARATOR . '.wpmc';
$file = $dir . DIRECTORY_SEPARATOR . 'secret.key';

if (file_exists($file)) {
    fwrite(STDERR, "Secret key আগে থেকেই আছে: $file\nঅভারাইট করা হয়নি। নতুন key চাইলে আগে ওটা সরিয়ে ফেলুন।\n");
    exit(1);
}

if (!is_dir($dir)) {
    mkdir($dir, 0700, true);
}

$kp = sodium_crypto_sign_keypair();
file_put_contents($file, sodium_bin2hex(sodium_crypto_sign_secretkey($kp)));

echo "Secret key সেভ হয়েছে: $file\n";
echo "(এটা ব্যাকআপ রাখুন, repo তে কখনো দেবেন না)\n\n";
echo "PUBLIC KEY (wpmc-updater.php এর WPMC_PUBKEY তে বসান):\n";
echo sodium_bin2hex(sodium_crypto_sign_publickey($kp)) . "\n";