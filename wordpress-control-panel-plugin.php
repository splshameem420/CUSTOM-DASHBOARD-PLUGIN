<?php
/**
 * Plugin Name: WP Master Connector (Secure)
 * Description: Connects this WordPress site to your local Master Admin Panel using signed (HMAC) requests.
 * Version: 2.3
 * Author: AKASH MIA
 * License: MIT
 * License URI: https://opensource.org/licenses/MIT
 * Text Domain: wpmc
 * Author URI: akashmiaofficial.icu
 */

if (!defined('ABSPATH')) exit;

/*
 * wp-config.php তে (প্রয়োজনে, "That's all, stop editing!" লাইনের আগে):
 *    define('WPMC_DEBUG', true);      // ব্যর্থতার আসল কারণ দেখাবে (টেস্ট শেষে মুছে দিন)
 *   define('WPMC_ALLOW_HTTP', true);  // লাইভ সাইটে জোর করে HTTP চালু করতে (ঝুঁকিপূর্ণ, এড়িয়ে চলুন)
 *
 * লোকাল সাইটে (localhost, .local, .test, 192.168.x.x) HTTP আপনা-আপনি চলবে।
 */

const WPMC_MAX_SKEW    = 60;  // টাইমস্ট্যাম্পের সর্বোচ্চ পার্থক্য (সেকেন্ড)
const WPMC_TOKEN_TTL   = 30;  // লগইন টোকেনের মেয়াদ (সেকেন্ড)
const WPMC_MAX_FAILS   = 10;  // ভুল চেষ্টার সীমা
const WPMC_FAIL_WINDOW = 300; // ভুল চেষ্টার সময়সীমা (সেকেন্ড)

// ১. সিক্রেট কী তৈরি
register_activation_hook(__FILE__, function () {
    if (!get_option('wpmc_secret_key')) {
        update_option('wpmc_secret_key', bin2hex(random_bytes(32)), false);
    }
});

register_uninstall_hook(__FILE__, 'wpmc_uninstall');
function wpmc_uninstall() {
    delete_option('wpmc_secret_key');
}

// ২. এডমিন পেজ: কী দেখানো ও রিজেনারেট করা
add_action('admin_menu', function () {
    add_options_page('WP Master Connector', 'Master Connector', 'manage_options', 'wpmc-settings', function () {
        if (!current_user_can('manage_options')) return;

        if (isset($_POST['wpmc_regen']) && check_admin_referer('wpmc_regen_action')) {
            update_option('wpmc_secret_key', bin2hex(random_bytes(32)), false);
            echo '<div class="updated"><p>New Secret Key generated. Update it in your local admin panel.</p></div>';
        }

        $key = get_option('wpmc_secret_key');
        if (!$key) {
            $key = bin2hex(random_bytes(32));
            update_option('wpmc_secret_key', $key, false);
        }

        echo '<div class="wrap"><h2>WP Master Connector</h2>';
        echo '<p>Local Admin Panel Key:</p>';
        echo '<input type="text" value="' . esc_attr($key) . '" readonly style="width:100%;max-width:560px;padding:8px;font-family:monospace;" onclick="this.select();">';
        echo '<p style="color:#b32d2e;">Do not share this key. It grants admin access to this site.</p>';
        echo '<p>Site Type: <strong>' . (wpmc_is_local_site() ? 'LOCAL (HTTP will work)' : 'LIVE (HTTPS required)') . '</strong></p>';
        if (defined('WPMC_DEBUG') && WPMC_DEBUG) {
            echo '<p style="color:#b32d2e;"><strong>Warning:</strong> WPMC_DEBUG is enabled. Remove it from wp-config.php after testing.</p>';
        }
        echo '<form method="post">';
        wp_nonce_field('wpmc_regen_action');
        echo '<input type="submit" name="wpmc_regen" class="button" value="Generate New Key" onclick="return confirm(\'পুরনো কী বন্ধ হয়ে যাবে। নিশ্চিত?\');">';
        echo '</form></div>';
    });
});

// ৩. REST রুট
add_action('rest_api_init', function () {
    register_rest_route('wpmc/v1', '/status', [
        'methods'             => 'GET',
        'callback'            => 'wpmc_get_site_status',
        'permission_callback' => 'wpmc_verify_request',
    ]);

    register_rest_route('wpmc/v1', '/login-token', [
        'methods'             => 'POST',
        'callback'            => 'wpmc_generate_login_token',
        'permission_callback' => 'wpmc_verify_request',
    ]);
});

/**
 * সাইট লোকাল কি না, তা সাইটের নিজের সেটিং থেকে বোঝা হয়।
 * (রিকোয়েস্টের Host হেডার বিশ্বাস করা হয় না, কারণ ওটা নকল করা যায়।)
 */
function wpmc_is_local_site() {
    if (function_exists('wp_get_environment_type') && wp_get_environment_type() === 'local') {
        return true;
    }

    $host = strtolower((string) wp_parse_url(get_option('siteurl'), PHP_URL_HOST));

    if (in_array($host, ['localhost', '127.0.0.1', '::1'], true)) {
        return true;
    } elseif (preg_match('/\.(local|test|localhost)$/', $host)) {
        return true;
    } elseif (strpos($host, '192.168.') === 0 || strpos($host, '10.') === 0) {
        return true;
    }

    return false;
}

/**
 * সিগনেচার ভেরিফিকেশন।
 * ক্লায়েন্ট পাঠাবে: X-WPMC-Timestamp, X-WPMC-Nonce, X-WPMC-Signature
 * সিগনেচার = HMAC-SHA256(secret, METHOD \n ROUTE \n TIMESTAMP \n NONCE \n SHA256(BODY))
 * ROUTE উদাহরণ: /wpmc/v1/status
 */
function wpmc_verify_request($request) {
    $debug = defined('WPMC_DEBUG') && WPMC_DEBUG;

    // লাইভ সাইটে HTTPS আবশ্যক। লোকাল সাইটে HTTP চলবে।
    if (!is_ssl() && !wpmc_is_local_site() && !(defined('WPMC_ALLOW_HTTP') && WPMC_ALLOW_HTTP)) {
        return new WP_Error('https_required', 'HTTPS required', ['status' => 403]);
    }

    $ip  = isset($_SERVER['REMOTE_ADDR']) ? $_SERVER['REMOTE_ADDR'] : 'unknown';
    $tk  = 'wpmc_fail_' . md5($ip);
    $cnt = (int) get_transient($tk);
    if ($cnt >= WPMC_MAX_FAILS) {
        return new WP_Error('too_many_attempts', 'Too many attempts', ['status' => 429]);
    }

    $fail = function ($reason) use ($tk, $cnt, $debug) {
        set_transient($tk, $cnt + 1, WPMC_FAIL_WINDOW);
        $msg = $debug ? 'Invalid request: ' . $reason : 'Invalid request';
        return new WP_Error('forbidden', $msg, ['status' => 403]);
    };

    $secret = (string) get_option('wpmc_secret_key', '');
    $ts     = (string) $request->get_header('X-WPMC-Timestamp');
    $nonce  = (string) $request->get_header('X-WPMC-Nonce');
    $sig    = (string) $request->get_header('X-WPMC-Signature');

    if ($secret === '') return $fail('no_secret_on_site');
    if ($ts === '' || $nonce === '' || $sig === '') return $fail('headers_missing');
    if (!ctype_digit($ts)) return $fail('bad_timestamp');
    if (!preg_match('/^[a-f0-9]{16,64}$/', $nonce)) return $fail('bad_nonce');
    if (abs(time() - (int) $ts) > WPMC_MAX_SKEW) {
        return $fail('time_skew server=' . time() . ' client=' . $ts);
    }

    // রিপ্লে প্রটেকশন: একই nonce দ্বিতীয়বার চলবে না
    $nk = 'wpmc_nonce_' . $nonce;
    if (get_transient($nk)) return $fail('nonce_reused');

    $payload  = strtoupper($request->get_method()) . "\n"
              . $request->get_route() . "\n"
              . $ts . "\n"
              . $nonce . "\n"
              . hash('sha256', (string) $request->get_body());
    $expected = hash_hmac('sha256', $payload, $secret);

    if (!hash_equals($expected, strtolower($sig))) {
        return $fail('signature_mismatch route=' . $request->get_route());
    }

    set_transient($nk, 1, WPMC_MAX_SKEW * 2);
    delete_transient($tk);
    return true;
}

// সাইটের তথ্য
function wpmc_get_site_status()
{
    if (!function_exists('get_plugins')) {
        require_once ABSPATH . 'wp-admin/includes/plugin.php';
    }

    if (!function_exists('wp_get_theme')) {
        require_once ABSPATH . 'wp-admin/includes/theme.php';
    }

    // DB
    global $wp_db_version;
    $db_current    = (int) get_option('db_version');
    $db_target     = (int) $wp_db_version;
    $db_needs_up   = ($db_current < $db_target);

    // Core Update
    require_once ABSPATH . 'wp-admin/includes/update.php';
    $core_updates     = get_core_updates();
    $core_needs_up    = (!empty($core_updates) && isset($core_updates[0]->response) && $core_updates[0]->response !== 'latest');
    $latest_wp_ver    = $core_needs_up && !empty($core_updates[0]->current) ? (string) $core_updates[0]->current : get_bloginfo('version');

    // Plugin
    $all_plugins      = get_plugins();
    $active_plugins   = (array) get_option('active_plugins', []);
    $update_plugins   = get_site_transient('update_plugins');
    $plugin_updates   = (is_object($update_plugins) && isset($update_plugins->response)) ? count($update_plugins->response) : 0;

    // Theme
    $update_themes    = get_site_transient('update_themes');
    $active_theme     = wp_get_theme();
    $parent_theme     = $active_theme->parent();
    $theme_updates    = (is_object($update_themes) && isset($update_themes->response)) ? count($update_themes->response) : 0;

    // Posts count
    $post_counts      = wp_count_posts('post');
    $published_posts  = isset($post_counts->publish) ? (int) $post_counts->publish : 0;
    $draft_posts      = isset($post_counts->draft) ? (int) $post_counts->draft : 0;
    $pending_posts    = isset($post_counts->pending) ? (int) $post_counts->pending : 0;
    $trash_posts      = isset($post_counts->trash) ? (int) $post_counts->trash : 0;

    $has_any_update   = ($core_needs_up || $db_needs_up || $plugin_updates > 0 || $theme_updates > 0);

    return rest_ensure_response([
        'status'                  => 'online',
        'site_name'               => get_bloginfo('name'),
        'site_url'                => (string) site_url(),
        'home_url'                => (string) home_url(),
        'is_local'                => (bool) wpmc_is_local_site(),
        'ssl_active'              => (bool) is_ssl(),
        'wp_debug'                => (bool) (defined('WP_DEBUG') && WP_DEBUG),
        'wp_version'              => get_bloginfo('version'),
        'latest_wp_version'       => $latest_wp_ver,
        'core_needs_update'       => $core_needs_up,
        'php_version'             => phpversion(),
        'db_version'              => $db_current,
        'db_target_version'       => $db_target,
        'db_needs_update'         => $db_needs_up,
        'active_theme'            => $active_theme->exists() ? (string) $active_theme->get('Name') : '',
        'parent_theme'            => ($parent_theme && $parent_theme->exists()) ? (string) $parent_theme->get('Name') : '',
        'theme_stylesheet'        => get_stylesheet(),
        'theme_version'           => $active_theme->exists() ? (string) $active_theme->get('Version') : '',
        'theme_updates_available' => $theme_updates,
        'total_posts'             => $published_posts,
        'posts_breakdown'         => [
            'publish' => $published_posts,
            'draft'   => $draft_posts,
            'pending' => $pending_posts,
            'trash'   => $trash_posts,
        ],
        'total_plugins'           => count($all_plugins),
        'active_plugins'          => count($active_plugins),
        'inactive_plugins'        => max(0, count($all_plugins) - count($active_plugins)),
        'updates_available'       => $plugin_updates,
        'has_any_update'          => $has_any_update,
        'server_time'             => current_time('mysql'),
    ]);
}

// ওয়ান-টাইম লগইন টোকেন (৩০ সেকেন্ড)
function wpmc_generate_login_token($request) {
    $params   = $request->get_json_params();
    $username = (is_array($params) && !empty($params['username'])) ? sanitize_user($params['username']) : '';

    if ($username !== '') {
        $user = get_user_by('login', $username);
        if (!$user || !in_array('administrator', (array) $user->roles, true)) {
            return new WP_Error('no_admin', 'Administrator not found', ['status' => 404]);
        }
    } else {
        $admins = get_users(['role' => 'administrator', 'number' => 1, 'orderby' => 'ID', 'order' => 'ASC']);
        if (empty($admins)) {
            return new WP_Error('no_admin', 'No admin found', ['status' => 404]);
        }
        $user = $admins[0];
    }

    $token = bin2hex(random_bytes(32));
    // ডাটাবেসে টোকেনের হ্যাশ রাখা হয়, আসল টোকেন নয়
    set_transient('wpmc_login_' . hash('sha256', $token), (int) $user->ID, WPMC_TOKEN_TTL);

    return rest_ensure_response([
        'login_url'  => add_query_arg('wpmc_token', $token, admin_url()),
        'expires_in' => WPMC_TOKEN_TTL,
    ]);
}

// টোকেন দিয়ে লগইন
add_action('init', function () {
    if (!isset($_GET['wpmc_token'])) return;

    $token = sanitize_text_field(wp_unslash($_GET['wpmc_token']));
    if (!preg_match('/^[a-f0-9]{64}$/', $token)) return;

    $key     = 'wpmc_login_' . hash('sha256', $token);
    $user_id = get_transient($key);
    if (!$user_id) return;

    delete_transient($key); // এক টোকেন একবারই চলবে

    // টোকেন URL এ থাকে, তাই রেফারার লিক বন্ধ করা
    nocache_headers();
    header('Referrer-Policy: no-referrer');

    wp_set_current_user((int) $user_id);
    wp_set_auth_cookie((int) $user_id, false, is_ssl());
    wp_safe_redirect(admin_url());
    exit;
});

$wpmc_updater_file = __DIR__ . '/wpmc-updater.php';
if (file_exists($wpmc_updater_file)) {
    require_once $wpmc_updater_file;
    if (function_exists('wpmc_init_updater')) {
        wpmc_init_updater(__FILE__);
    }
}