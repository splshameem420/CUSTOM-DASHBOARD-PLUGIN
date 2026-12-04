<?php
if (!defined('ABSPATH')) exit;

const WPMC_GH_OWNER     = 'splshameem420';
const WPMC_GH_REPO      = 'CUSTOM-DASHBOARD-PLUGIN';
const WPMC_GH_BRANCH    = 'main';
const WPMC_GH_MAIN_FILE = 'wordpress-control-panel-plugin.php';

const WPMC_COMMIT_CACHE  = 'wpmc_gh_latest_commit_v2';
const WPMC_COMMIT_OPTION = 'wpmc_installed_commit_sha';

function wpmc_get_plugin_files_to_sync() {
    $files = [
        WPMC_GH_MAIN_FILE,
        basename(__FILE__), // wpmc-updater.php
    ];
    return array_values(array_unique(array_filter($files)));
}

function wpmc_get_latest_commit_bundle($force = false) {
    if (!$force) {
        $cached = get_transient(WPMC_COMMIT_CACHE);
        if (is_array($cached) && !empty($cached['sha']) && !empty($cached['files'])) {
            return $cached;
        }
    }

    // রিপোজিটরির main ব্রাঞ্চের সর্বশেষ commit আনা হচ্ছে
    $api_url = add_query_arg([
        'sha' => WPMC_GH_BRANCH,
        't'   => time(),
    ], sprintf('https://api.github.com/repos/%s/%s/commits', WPMC_GH_OWNER, WPMC_GH_REPO));

    $res = wp_remote_get($api_url, [
        'timeout' => 10,
        'headers' => [
            'Accept'     => 'application/vnd.github+json',
            'User-Agent' => 'WP-Master-Connector',
        ],
    ]);

    if (is_wp_error($res) || wp_remote_retrieve_response_code($res) !== 200) {
        return null;
    }

    $commits = json_decode(wp_remote_retrieve_body($res), true);
    if (!is_array($commits) || empty($commits[0]['sha'])) {
        return null;
    }

    $latest_sha = sanitize_text_field($commits[0]['sha']);
    $bundle_files = [];

    foreach (wpmc_get_plugin_files_to_sync() as $file_name) {
        $raw_url = sprintf(
            'https://raw.githubusercontent.com/%s/%s/%s/%s?sha=%s',
            WPMC_GH_OWNER,
            WPMC_GH_REPO,
            $latest_sha,
            ltrim($file_name, '/'),
            $latest_sha
        );

        $code_res = wp_remote_get($raw_url, ['timeout' => 10]);
        if (is_wp_error($code_res) || wp_remote_retrieve_response_code($code_res) !== 200) {
            return null;
        }

        $content = wp_remote_retrieve_body($code_res);
        if (!is_string($content) || $content === '') {
            return null;
        }

        if ($file_name === WPMC_GH_MAIN_FILE && strpos($content, 'Plugin Name:') === false) {
            return null;
        }

        $bundle_files[$file_name] = $content;
    }

    $data = [
        'sha'     => $latest_sha,
        'short'   => substr($latest_sha, 0, 7),
        'package' => sprintf(
            'https://github.com/%s/%s/archive/%s.zip',
            WPMC_GH_OWNER,
            WPMC_GH_REPO,
            $latest_sha
        ),
        'files'   => $bundle_files,
    ];

    set_transient(WPMC_COMMIT_CACHE, $data, 5 * MINUTE_IN_SECONDS);
    return $data;
}

function wpmc_init_updater($main_file) {
    $plugin_file = plugin_basename($main_file);

    add_action('admin_init', function () {
        if (get_option(WPMC_COMMIT_OPTION, '') === '') {
            $latest = wpmc_get_latest_commit_bundle();
            if ($latest && !empty($latest['sha'])) {
                update_option(WPMC_COMMIT_OPTION, $latest['sha'], false);
            }
        }
    });

    add_filter('pre_set_site_transient_update_plugins', function ($transient) use ($plugin_file) {
        if (!is_object($transient)) {
            $transient = new stdClass();
        }

        $latest    = wpmc_get_latest_commit_bundle();
        $installed = (string) get_option(WPMC_COMMIT_OPTION, '');

        if ($latest && !empty($latest['sha']) && $latest['sha'] !== $installed) {
            $item              = new stdClass();
            $item->slug        = dirname($plugin_file) === '.' ? basename($plugin_file, '.php') : dirname($plugin_file);
            $item->plugin      = $plugin_file;
            $item->new_version = 'commit-' . $latest['short'];
            $item->url         = sprintf('https://github.com/%s/%s', WPMC_GH_OWNER, WPMC_GH_REPO);
            $item->package     = $latest['package'];

            $transient->response[$plugin_file] = $item;
        }

        return $transient;
    });

    add_filter('auto_update_plugin', function ($update, $item) use ($plugin_file) {
        if (isset($item->plugin) && $item->plugin === $plugin_file) {
            return true;
        }
        return $update;
    }, 10, 2);

    add_filter('upgrader_pre_download', function ($reply, $package) {
        $latest = wpmc_get_latest_commit_bundle(true);
        if (!$latest || empty($latest['package']) || $package !== $latest['package']) {
            return $reply;
        }

        if (!class_exists('ZipArchive')) {
            return new WP_Error('wpmc_no_ziparchive', 'সার্ভারে ZipArchive সাপোর্ট নেই।');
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

        // WP_Upgrader ফোল্ডারের ভেতরের ফাইলগুলো ঠিকমতো রিপ্লেস করার জন্য রুট ফোল্ডার রাখা হলো
        $folder_name = WPMC_GH_REPO . '-' . $latest['short'];
        foreach ($latest['files'] as $fname => $fcontent) {
            $zip->addFromString($folder_name . '/' . $fname, $fcontent);
        }
        $zip->close();

        return $tmp_zip;
    }, 10, 3);

    add_action('upgrader_process_complete', function ($upgrader, $hook_extra) use ($plugin_file) {
        if (empty($hook_extra['plugins']) || !in_array($plugin_file, (array) $hook_extra['plugins'], true)) {
            return;
        }
        $latest = wpmc_get_latest_commit_bundle(true);
        if ($latest && !empty($latest['sha'])) {
            update_option(WPMC_COMMIT_OPTION, $latest['sha'], false);
        }
    }, 10, 2);
}