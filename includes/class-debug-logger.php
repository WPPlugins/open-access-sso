<?php
/**
 * Debug Logger utility class.
 *
 * Provides static methods for logging SAML events when debug mode
 * is enabled. Stores log entries in the WordPress options table
 * with a maximum of 200 entries.
 *
 * @package OpenAccessSSO
 * @since   1.0.0
 */

namespace OpenAccessSSO; // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedNamespaceFound -- OpenAccessSSO is the plugin's unique namespace (a valid prefix per the WP plugin guidelines).

// Prevent direct access.
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Class Debug_Logger
 *
 * Simple static utility class for logging SAML events for troubleshooting.
 *
 * @since 1.0.0
 */
class Debug_Logger {

	/**
	 * Log a SAML event if debug mode is enabled.
	 *
	 * @since 1.0.0
	 *
	 * @param string $event   Event type (e.g., 'authn_request', 'response_received', 'login_success').
	 * @param string $message Human-readable description.
	 * @param array  $context Additional data (IdP slug, attributes, errors, etc.).
	 * @param bool   $force   Record even when debug_mode is off. Reserved for
	 *                        rare, bounded events (caught exceptions) whose
	 *                        detail would otherwise be lost on managed hosts
	 *                        where this log is the only observability.
	 *
	 * @return void
	 */
	public static function log( string $event, string $message, array $context = array(), bool $force = false ): void {
		if ( ! $force && ! oasso_get_setting( 'debug_mode', false ) ) {
			return;
		}

		$entry = array(
			'time'    => current_time( 'mysql', true ),
			'event'   => sanitize_key( $event ),
			'message' => sanitize_text_field( $message ),
			'context' => self::sanitize_context( $context ),
			'ip'      => isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( $_SERVER['REMOTE_ADDR'] ) : '', // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- REMOTE_ADDR does not need unslash.
		);

		$log = get_option( 'oasso_debug_log', array() );
		if ( ! is_array( $log ) ) {
			$log = array();
		}

		// Keep last 200 entries max.
		$log[] = $entry;
		if ( count( $log ) > 200 ) {
			$log = array_slice( $log, -200 );
		}

		update_option( 'oasso_debug_log', $log, false ); // false = don't autoload.
	}

	/**
	 * Get all log entries.
	 *
	 * @since 1.0.0
	 *
	 * @return array Array of log entries.
	 */
	public static function get_log(): array {
		$log = get_option( 'oasso_debug_log', array() );
		return is_array( $log ) ? $log : array();
	}

	/**
	 * Recursively sanitize a context array.
	 *
	 * Ensures SAML attributes and other arbitrary data stored in the
	 * debug log cannot contain HTML/script payloads (defense-in-depth).
	 *
	 * @since 1.4.1
	 *
	 * @param array $data The context data to sanitize.
	 *
	 * @return array Sanitized context data.
	 */
	private static function sanitize_context( array $data ): array {
		$clean = array();
		foreach ( $data as $key => $value ) {
			$key = sanitize_text_field( (string) $key );
			if ( is_array( $value ) ) {
				$clean[ $key ] = self::sanitize_context( $value );
			} elseif ( is_bool( $value ) || is_int( $value ) || is_float( $value ) ) {
				$clean[ $key ] = $value;
			} else {
				$clean[ $key ] = sanitize_text_field( (string) $value );
			}
		}
		return $clean;
	}

	/**
	 * Clear the log.
	 *
	 * @since 1.0.0
	 *
	 * @return void
	 */
	public static function clear_log(): void {
		delete_option( 'oasso_debug_log' );
	}
}
