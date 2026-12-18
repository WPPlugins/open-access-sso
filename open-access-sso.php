<?php
/**
 * Plugin Name:       Open Access SSO
 * Plugin URI:        https://codeberg.org/idgold/open-access-sso
 * Description:       Open-source SAML 2.0 and OpenID Connect SSO with access control. Map identity-provider attributes and claims to WordPress roles. Multi-IdP, GPL-licensed.
 * Version:           3.1.3
 * Requires at least: 6.0
 * Requires PHP:      8.1
 * Author:            idgold
 * Author URI:        https://codeberg.org/idgold
 * License:           GPLv2 or later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       open-access-sso
 * Domain Path:       /languages
 *
 * @package OpenAccessSSO
 */

// Prevent direct access.
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/*
|--------------------------------------------------------------------------
| Plugin Constants
|--------------------------------------------------------------------------
*/

define( 'OASSO_VERSION', '3.1.3' );
define( 'OASSO_PLUGIN_FILE', __FILE__ );
define( 'OASSO_PLUGIN_DIR', plugin_dir_path( __FILE__ ) );
define( 'OASSO_PLUGIN_URL', plugin_dir_url( __FILE__ ) );
define( 'OASSO_PLUGIN_BASENAME', plugin_basename( __FILE__ ) );

/*
|--------------------------------------------------------------------------
| Emergency Bypass
|--------------------------------------------------------------------------
|
| If OASSO_BYPASS is defined as true in wp-config.php, the plugin will
| skip forced-SSO redirects so an administrator can regain access to
| the standard WordPress login form.
|
*/

// When OASSO_BYPASS is true, forced SSO is disabled so admins can
// access the standard WordPress login form. Individual modules
// check this constant before redirecting.

/*
|--------------------------------------------------------------------------
| Composer Autoloader
|--------------------------------------------------------------------------
*/

$oasso_autoload = OASSO_PLUGIN_DIR . 'vendor/autoload.php';

if ( file_exists( $oasso_autoload ) ) {
	require_once $oasso_autoload;
} else {
	/**
	 * Show an admin notice when Composer dependencies are missing.
	 *
	 * @since 1.0.0
	 */
	add_action(
		'admin_notices',
		function () {
			printf(
				'<div class="notice notice-error"><p>%s</p></div>',
				esc_html__(
					'Open Access SSO: Composer dependencies are missing. Please run "composer install" in the plugin directory.',
					'open-access-sso'
				)
			);
		}
	);
	return; // Bail early — the plugin cannot function without its dependencies.
}

/*
|--------------------------------------------------------------------------
| Shared Helpers
|--------------------------------------------------------------------------
*/

require_once OASSO_PLUGIN_DIR . 'includes/helpers.php';

/*
|--------------------------------------------------------------------------
| Bootstrap
|--------------------------------------------------------------------------
*/

add_action( 'plugins_loaded', array( \OpenAccessSSO\Plugin::class, 'instance' ) );

register_activation_hook( __FILE__, array( \OpenAccessSSO\Plugin::class, 'activate' ) );
register_deactivation_hook( __FILE__, array( \OpenAccessSSO\Plugin::class, 'deactivate' ) );
