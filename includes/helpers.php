<?php
/**
 * Shared utility functions for Open Access SSO.
 *
 * All functions are in the global namespace with the `oasso_` prefix so they
 * can be called from any context without an `use` statement.
 *
 * @package OpenAccessSSO
 * @since   1.0.0
 */

// Prevent direct access.
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/*
|--------------------------------------------------------------------------
| Generic Option Helpers
|--------------------------------------------------------------------------
|
| Thin wrappers around the WordPress Options API that automatically apply
| the `oasso_` prefix to every key, keeping the rest of the codebase free
| from magic prefix strings.
|
*/

/**
 * Retrieve a plugin option.
 *
 * @since 1.0.0
 *
 * @param string $key     Option key (without the `oasso_` prefix).
 * @param mixed  $default Value to return when the option does not exist.
 *
 * @return mixed
 */
function oasso_get_option( $key, $default = null ) {
	return get_option( 'oasso_' . $key, $default );
}

/**
 * Update (or create) a plugin option.
 *
 * @since 1.0.0
 *
 * @param string $key   Option key (without the `oasso_` prefix).
 * @param mixed  $value The value to store.
 *
 * @return bool True if the option was updated, false otherwise.
 */
function oasso_update_option( $key, $value ) {
	return update_option( 'oasso_' . $key, $value );
}

/**
 * Delete a plugin option.
 *
 * @since 1.0.0
 *
 * @param string $key Option key (without the `oasso_` prefix).
 *
 * @return bool True if the option was deleted, false otherwise.
 */
function oasso_delete_option( $key ) {
	return delete_option( 'oasso_' . $key );
}

/*
|--------------------------------------------------------------------------
| Settings Array Helpers
|--------------------------------------------------------------------------
|
| The `oasso_settings` option stores a serialised array of global plugin
| settings. These helpers read/write individual keys within that array
| without overwriting unrelated keys.
|
*/

/**
 * Read a single key from the `oasso_settings` array.
 *
 * @since 1.0.0
 *
 * @param string $key     The settings key to retrieve.
 * @param mixed  $default Value to return if the key is not set.
 *
 * @return mixed
 */
function oasso_get_setting( $key, $default = null ) {
	$settings = get_option( 'oasso_settings', array() );

	if ( ! is_array( $settings ) ) {
		return $default;
	}

	return array_key_exists( $key, $settings ) ? $settings[ $key ] : $default;
}

/**
 * Update a single key within the `oasso_settings` array.
 *
 * Only the specified key is changed; all other keys are preserved.
 *
 * @since 1.0.0
 *
 * @param string $key   The settings key to update.
 * @param mixed  $value The new value.
 *
 * @return bool True on success, false on failure.
 */
function oasso_update_setting( $key, $value ) {
	$settings = get_option( 'oasso_settings', array() );

	if ( ! is_array( $settings ) ) {
		$settings = array();
	}

	$settings[ $key ] = $value;

	return update_option( 'oasso_settings', $settings );
}

/*
|--------------------------------------------------------------------------
| Module Helpers
|--------------------------------------------------------------------------
*/

/**
 * Check whether a given module is enabled in the plugin settings.
 *
 * @since 1.0.0
 *
 * @param string $module_slug The module slug (e.g. 'role_mapping', 'woocommerce').
 *
 * @return bool
 */
function oasso_is_module_enabled( $module_slug ) {
	$enabled = oasso_get_setting( 'enabled_modules', array() );

	if ( ! is_array( $enabled ) ) {
		return false;
	}

	return in_array( $module_slug, $enabled, true );
}

/*
|--------------------------------------------------------------------------
| IdP Helpers
|--------------------------------------------------------------------------
*/

/**
 * Retrieve the configuration array for a specific Identity Provider.
 *
 * @since 1.0.0
 *
 * @param string $slug The IdP slug.
 *
 * @return mixed The IdP configuration array, or false if not found.
 */
function oasso_get_idp_config( $slug ) {
	return get_option( 'oasso_idp_' . $slug );
}

/**
 * Retrieve the ordered list of configured IdP slugs.
 *
 * @since 1.0.0
 *
 * @return string[] Array of IdP slugs.
 */
function oasso_get_idp_list() {
	$list = get_option( 'oasso_idp_list', array() );

	return is_array( $list ) ? $list : array();
}

/*
|--------------------------------------------------------------------------
| Sanitisation Helpers
|--------------------------------------------------------------------------
*/

/**
 * Sanitise a string into a valid slug (lowercase alphanumeric + hyphens).
 *
 * @since 1.0.0
 *
 * @param string $input Raw input string.
 *
 * @return string Sanitised slug.
 */
function oasso_sanitize_slug( $input ) {
	$slug = strtolower( trim( $input ) );
	$slug = preg_replace( '/[^a-z0-9-]/', '-', $slug );
	$slug = preg_replace( '/-+/', '-', $slug );
	$slug = trim( $slug, '-' );

	return $slug;
}

/*
|--------------------------------------------------------------------------
| Path / URL Helpers
|--------------------------------------------------------------------------
*/

/**
 * Build a full URL to a file within the plugin directory.
 *
 * @since 1.0.0
 *
 * @param string $path Relative path inside the plugin folder.
 *
 * @return string Absolute URL.
 */
function oasso_plugin_url( $path = '' ) {
	return OASSO_PLUGIN_URL . ltrim( $path, '/' );
}

/**
 * Build a full filesystem path to a file within the plugin directory.
 *
 * @since 1.0.0
 *
 * @param string $path Relative path inside the plugin folder.
 *
 * @return string Absolute filesystem path.
 */
function oasso_plugin_dir( $path = '' ) {
	return OASSO_PLUGIN_DIR . ltrim( $path, '/' );
}

/**
 * Check whether the force-SSO bypass is currently active.
 *
 * Returns true when any of the following conditions are met:
 *  1. The OASSO_BYPASS constant is defined and truthy in wp-config.php.
 *  2. A valid signed oasso_bypass cookie is present (includes cookies
 *     set in the current request via $_COOKIE superglobal).
 *
 * This is used by both the login-page force-SSO handler and the
 * page restrictor "require login for all pages" feature.
 *
 * @since 1.0.0
 *
 * @return bool
 */
function oasso_is_bypass_active(): bool {
	// 1. Emergency constant bypass.
	if ( defined( 'OASSO_BYPASS' ) && OASSO_BYPASS ) {
		return true;
	}

	// 2. Signed cookie bypass.
	if ( isset( $_COOKIE['oasso_bypass'] ) ) { // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
		$configured_key = oasso_get_setting( 'bypass_secret_key', '' );

		if ( ! empty( $configured_key ) ) {
			$expected = hash_hmac( 'sha256', 'oasso_bypass', $configured_key . wp_salt( 'auth' ) );

			if ( hash_equals( $expected, wp_unslash( $_COOKIE['oasso_bypass'] ) ) ) { // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
				return true;
			}
		}
	}

	// 3. Query-string bypass key — works on any URL (not just wp-login.php).
	//    Sets a signed cookie so subsequent requests are bypassed automatically.
	//    Accepted as a top-level query param AND as a nested parameter inside
	//    redirect_to: WordPress's auth_redirect() strips query params off a
	//    wp-admin URL and stuffs them into redirect_to when bouncing the user
	//    to wp-login.php, so the key only reaches us via redirect_to when an
	//    admin hits /wp-admin/?oasso_bypass_key=... directly. The value is
	//    still compared with hash_equals against the configured secret and
	//    subject to the per-IP rate limit below, so redirect_to isn't a
	//    smuggling surface.
	// phpcs:ignore WordPress.Security.NonceVerification.Recommended
	$bypass_key_value = isset( $_GET['oasso_bypass_key'] )
		? sanitize_text_field( wp_unslash( $_GET['oasso_bypass_key'] ) ) // phpcs:ignore WordPress.Security.NonceVerification.Recommended
		: '';

	if ( '' === $bypass_key_value && isset( $_GET['redirect_to'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$redirect_url = esc_url_raw( wp_unslash( $_GET['redirect_to'] ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$query_string = wp_parse_url( $redirect_url, PHP_URL_QUERY );
		if ( is_string( $query_string ) && '' !== $query_string ) {
			$parsed_query = array();
			parse_str( $query_string, $parsed_query );
			if ( ! empty( $parsed_query['oasso_bypass_key'] ) ) {
				$bypass_key_value = sanitize_text_field( (string) $parsed_query['oasso_bypass_key'] );
			}
		}
	}

	if ( '' === $bypass_key_value ) {
		return false;
	}

	$configured_key = oasso_get_setting( 'bypass_secret_key', '' );
	if ( empty( $configured_key ) ) {
		return false;
	}

	// Rate-limit failed bypass-key attempts per IP to frustrate brute force.
	// Window: 15 minutes / 20 attempts. A legitimate admin will rarely hit
	// this; an attacker hammering the key will.
	$ip         = isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '';
	$rate_key   = 'oasso_bypass_rl_' . md5( (string) $ip );
	$attempts   = (int) get_transient( $rate_key );
	if ( $attempts >= 20 ) {
		return false;
	}

	if ( ! hash_equals( $configured_key, $bypass_key_value ) ) {
		set_transient( $rate_key, $attempts + 1, 15 * 60 );
		return false;
	}

	$cookie_value = hash_hmac( 'sha256', 'oasso_bypass', $configured_key . wp_salt( 'auth' ) );
	if ( ! headers_sent() ) {
		setcookie( 'oasso_bypass', $cookie_value, 0, COOKIEPATH, COOKIE_DOMAIN, is_ssl(), true );
	}
	// Populate $_COOKIE so the bypass works in the same request.
	$_COOKIE['oasso_bypass'] = $cookie_value; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
	return true;
}
