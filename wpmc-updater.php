<?php
if (!defined('ABSPATH')) exit;

const WPMC_GH_OWNER     = 'splshameem420';
const WPMC_GH_REPO      = 'CUSTOM-DASHBOARD-PLUGIN';
const WPMC_GH_BRANCH    = 'main';
const WPMC_GH_MAIN_FILE = 'wordpress-control-panel-plugin.php';

// tools/keygen.php চালালে যে PUBLIC KEY (৬৪ অক্ষরের hex) পাবেন, সেটা এখানে বসান।
const WPMC_PUBKEY = 'de71963ef3512c4155bccfab38932a63436363ad213cd717d18b3ac84cbce8b5';

const WPMC_COMMIT_CACHE  = 'wpmc_gh_latest_commit_v3';
const WPMC_FAIL_CACHE    = 'wpmc_gh_fail_v3';
const WPMC_PENDING       = 'wpmc_pending_install';
const WPMC_COMMIT_OPTION = 'wpmc_installed_commit_sha';
const WPMC_BUILT_OPTION  = 'wpmc_installed_built_at';

/*
 * wp-config.php তে চাইলে: define('WPMC_DISABLE_AUTO_UPDATE', true);
 * দিলে আপডেট আপনা-আপনি ইনস্টল হবে না, শুধু "Update available" দেখাবে।
 *
 * গুরুত্বপূর্ণ: এই তালিকা আর tools/sign.php এর $files তালিকা একই থাকতে হবে।
 */
function wpmc_get_plugin_files_to_sync() {
    $files = [
        WPMC_GH_MAIN_FILE,
        basename(__FILE__), // wpmc-updater.php
    ];
    return array_values(array_unique(array_filter($files)));
}

function wpmc_http_get($url, $headers = []) {
    $res = wp_remote_get($url, [
        'timeout' => 10,
        'headers' => $headers + ['User-Agent' => 'WP-Master-Connector'],
    ]);
    if (is_wp_error($res) || wp_remote_retrieve_response_code($res) !== 200) {
        return null;
    }
    $body = wp_remote_retrieve_body($res);
    return (is_string($body) && $body !== '') ? $body : null;
}

function wpmc_pubkey_bin() {
    if (!function_exists('sodium_hex2bin')) return null;
    if (!preg_match('/^[a-f0-9]{64}$/i', WPMC_PUBKEY)) return null;
    return sodium_hex2bin(WPMC_PUBKEY);
}

/**
 * manifest.json এর Ed25519 সিগনেচার যাচাই + প্রতিটি ফাইলের SHA256 মেলানো।
 * সফল হলে manifest এর built_at (int) ফেরত দেয়, ব্যর্থ হলে false।
 */
function wpmc_verify_manifest($sha, array $files) {
    if (!function_exists('sodium_crypto_sign_verify_detached')) return false;
    $pub = wpmc_pubkey_bin();
    if (!$pub) return false;

    $base = sprintf('https://raw.githubusercontent.com/%s/%s/%s/', WPMC_GH_OWNER, WPMC_GH_REPO, $sha);
    $json = wpmc_http_get($base . 'manifest.json');
    $sig  = wpmc_http_get($base . 'manifest.sig');
    if (!$json || !$sig) return false;

    $sig = trim($sig);
    if (!preg_match('/^[a-f0-9]{128}$/i', $sig)) return false;
    if (!sodium_crypto_sign_verify_detached(sodium_hex2bin($sig), $json, $pub)) return false;

    $m = json_decode($json, true);
    if (!is_array($m) || empty($m['built_at']) || empty($m['files']) || !is_array($m['files'])) {
        return false;
    }

    foreach ($files as $name => $content) {
        if (empty($m['files'][$name])) return false;
        if (!hash_equals((string) $m['files'][$name], hash('sha256', $content))) return false;
    }

    return (int) $m['built_at'];
}

/**
 * নির্দিষ্ট commit এর ফাইল নামিয়ে সিগনেচার যাচাই করে bundle বানায়।
 * যাচাই ব্যর্থ হলে null।
 */
function wpmc_build_bundle($sha) {
    $sha = strtolower((string) $sha);
    if (!preg_match('/^[a-f0-9]{40}$/', $sha)) return null;

    $files = [];
    foreach (wpmc_get_plugin_files_to_sync() as $name) {
        $url = sprintf(
            'https://raw.githubusercontent.com/%s/%s/%s/%s',
            WPMC_GH_OWNER,
            WPMC_GH_REPO,
            $sha,
            ltrim($name, '/')
        );
        $content = wpmc_http_get($url);
        if ($content === null) return null;

        if ($name === WPMC_GH_MAIN_FILE && strpos($content, 'Plugin Name:') === false) {
            return null;
        }
        $files[$name] = $content;
    }

    $built = wpmc_verify_manifest($sha, $files);
    if (!$built) return null;

    return [
        'sha'      => $sha,
        'short'    => substr($sha, 0, 7),
        'built_at' => $built,
        'package'  => sprintf('https://github.com/%s/%s/archive/%s.zip', WPMC_GH_OWNER, WPMC_GH_REPO, $sha),
        'files'    => $files,
    ];
}

function wpmc_get_latest_commit_bundle($force = false) {
    if (!$force) {
        $cached = get_transient(WPMC_COMMIT_CACHE);
        if (is_array($cached) && !empty($cached['sha']) && !empty($cached['files'])) {
            return $cached;
        }
        // সাম্প্রতিক ব্যর্থতার পর কিছুক্ষণ আর GitHub এ ধাক্কা না দেওয়া
        if (get_transient(WPMC_FAIL_CACHE)) {
            return null;
        }
    }

    $api_url = add_query_arg([
        'sha'      => WPMC_GH_BRANCH,
        'per_page' => 1,
        't'        => time(),
    ], sprintf('https://api.github.com/repos/%s/%s/commits', WPMC_GH_OWNER, WPMC_GH_REPO));

    $body    = wpmc_http_get($api_url, ['Accept' => 'application/vnd.github+json']);
    $commits = $body ? json_decode($body, true) : null;
    $sha     = (is_array($commits) && !empty($commits[0]['sha']))
             ? strtolower(sanitize_text_field($commits[0]['sha']))
             : '';

    $bundle = $sha !== '' ? wpmc_build_bundle($sha) : null;

    if (!$bundle) {
        set_transient(WPMC_FAIL_CACHE, 1, 5 * MINUTE_IN_SECONDS);
        return null;
    }

    set_transient(WPMC_COMMIT_CACHE, $bundle, 5 * MINUTE_IN_SECONDS);
    return $bundle;
}

function wpmc_init_updater($main_file) {
    $plugin_file = plugin_basename($main_file);

    // প্রথমবার (বা পুরনো updater থেকে আসার পর): বর্তমান ভার্সন রেকর্ড করা
    add_action('admin_init', function () {
        if (get_transient('wpmc_init_backoff')) return;

        $installed_sha   = (string) get_option(WPMC_COMMIT_OPTION, '');
        $installed_built = (int) get_option(WPMC_BUILT_OPTION, 0);
        if ($installed_sha !== '' && $installed_built > 0) return;

        $latest = wpmc_get_latest_commit_bundle();
        if (!$latest) {
            set_transient('wpmc_init_backoff', 1, 15 * MINUTE_IN_SECONDS);
            return;
        }

        if ($installed_sha === '' || $installed_sha === $latest['sha']) {
            update_option(WPMC_COMMIT_OPTION, $latest['sha'], false);
            update_option(WPMC_BUILT_OPTION, (int) $latest['built_at'], false);
        }
    });

    // নতুন (সাইন করা) commit থাকলে WordPress কে আপডেট দেখানো
    add_filter('pre_set_site_transient_update_plugins', function ($transient) use ($plugin_file) {
        if (!is_object($transient)) {
            $transient = new stdClass();
        }

        $latest          = wpmc_get_latest_commit_bundle();
        $installed_sha   = (string) get_option(WPMC_COMMIT_OPTION, '');
        $installed_built = (int) get_option(WPMC_BUILT_OPTION, 0);

        // built_at বড় হতে হবে: পুরনো সাইন করা commit দিয়ে rollback ঠেকানো
        if ($latest && $latest['sha'] !== $installed_sha && $latest['built_at'] > $installed_built) {
            $item              = new stdClass();
            $item->slug        = dirname($plugin_file) === '.' ? basename($plugin_file, '.php') : dirname($plugin_file);
            $item->plugin      = $plugin_file;
            $item->new_version = '2.2.' . gmdate('YmdHi', (int) $latest['built_at']);
            $item->url         = sprintf('https://github.com/%s/%s', WPMC_GH_OWNER, WPMC_GH_REPO);
            $item->package     = $latest['package'];

            if (!isset($transient->response) || !is_array($transient->response)) {
                $transient->response = [];
            }
            $transient->response[$plugin_file] = $item;
        }

        return $transient;
    });

    add_filter('auto_update_plugin', function ($update, $item) use ($plugin_file) {
        if (!isset($item->plugin) || $item->plugin !== $plugin_file) {
            return $update;
        }
        if (defined('WPMC_DISABLE_AUTO_UPDATE') && WPMC_DISABLE_AUTO_UPDATE) {
            return false;
        }
        if (get_option('wpmc_auto_update_disabled', false)) {
            return false;
        }
        return true;
    }, 20, 2);

    // GitHub এর zip এর বদলে নিজের যাচাই-করা zip বানানো
    add_filter('upgrader_pre_download', function ($reply, $package) {
        $prefix = sprintf('https://github.com/%s/%s/archive/', WPMC_GH_OWNER, WPMC_GH_REPO);
        if (!is_string($package) || strpos($package, $prefix) !== 0) {
            return $reply;
        }

        // এখান থেকে আর কখনো যাচাই ছাড়া GitHub zip নামানো হবে না
        if (!preg_match('~/archive/([a-f0-9]{40})\.zip$~', $package, $m)) {
            return new WP_Error('wpmc_bad_package', 'প্যাকেজ URL ঠিক নেই।');
        }

        if (!class_exists('ZipArchive')) {
            return new WP_Error('wpmc_no_ziparchive', 'সার্ভারে ZipArchive সাপোর্ট নেই।');
        }

        $bundle = wpmc_build_bundle($m[1]);
        if (!$bundle) {
            return new WP_Error('wpmc_verify_failed', 'সিগনেচার যাচাই ব্যর্থ, আপডেট বাতিল করা হয়েছে।');
        }
        if ($bundle['built_at'] <= (int) get_option(WPMC_BUILT_OPTION, 0)) {
            return new WP_Error('wpmc_rollback', 'এটা বর্তমান ভার্সনের চেয়ে পুরনো, আপডেট বাতিল।');
        }

        $tmp_zip = wp_tempnam('wpmc_bundle_');
        if (!$tmp_zip) {
            return new WP_Error('wpmc_tmp_fail', 'Temp ফাইল তৈরি করা যায়নি।');
        }

        $zip = new ZipArchive();
        if ($zip->open($tmp_zip, ZipArchive::CREATE | ZipArchive::OVERWRITE) !== true) {
            @unlink($tmp_zip);
            return new WP_Error('wpmc_zip_fail', 'টেম্পোরারি ZIP তৈরি ব্যর্থ হয়েছে।');
        }

        $folder_name = WPMC_GH_REPO . '-' . $bundle['short'];
        foreach ($bundle['files'] as $fname => $fcontent) {
            $zip->addFromString($folder_name . '/' . $fname, $fcontent);
        }
        $zip->close();

        // ঠিক এই bundle টাই ইনস্টল হচ্ছে, শেষে এটাই রেকর্ড হবে
        set_transient(WPMC_PENDING, [
            'sha'      => $bundle['sha'],
            'built_at' => $bundle['built_at'],
        ], HOUR_IN_SECONDS);

        return $tmp_zip;
    }, 10, 3);

    // zip এর ভেতরের ফোল্ডারের নাম বদলে পুরনো প্লাগিন ফোল্ডারের নামে রাখা,
    // নইলে WordPress আলাদা নামের নতুন ফোল্ডারে ইনস্টল করে ফেলবে
    add_filter('upgrader_source_selection', function ($source, $remote_source, $upgrader, $hook_extra = []) use ($plugin_file) {
        if (empty($hook_extra['plugin']) || $hook_extra['plugin'] !== $plugin_file) {
            return $source;
        }
        $target = dirname($plugin_file);
        if ($target === '.') {
            return $source;
        }

        $new_source = trailingslashit($remote_source) . $target . '/';
        if (trailingslashit($source) === $new_source) {
            return $source;
        }

        global $wp_filesystem;
        if ($wp_filesystem && $wp_filesystem->move($source, $new_source, true)) {
            return $new_source;
        }
        return new WP_Error('wpmc_rename_fail', 'প্লাগিন ফোল্ডারের নাম ঠিক করা যায়নি।');
    }, 10, 4);

    add_action('upgrader_process_complete', function ($upgrader, $hook_extra) use ($plugin_file) {
        if (empty($hook_extra['plugins']) || !in_array($plugin_file, (array) $hook_extra['plugins'], true)) {
            return;
        }
        $pending = get_transient(WPMC_PENDING);
        if (is_array($pending) && !empty($pending['sha'])) {
            update_option(WPMC_COMMIT_OPTION, $pending['sha'], false);
            update_option(WPMC_BUILT_OPTION, (int) $pending['built_at'], false);
            delete_transient(WPMC_PENDING);
            delete_transient(WPMC_COMMIT_CACHE);
        }
    }, 10, 2);
}