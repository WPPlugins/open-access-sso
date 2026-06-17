<?php
/**
 * Atomic Replay Protection Store.
 *
 * Uses a custom database table with a UNIQUE constraint to atomically
 * check-and-consume SAML request IDs and assertion IDs, preventing
 * the TOCTOU race condition inherent in WordPress transients.
 *
 * @package OpenAccessSSO
 * @since   1.4.0
 */

namespace OpenAccessSSO; // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedNamespaceFound -- OpenAccessSSO is the plugin's unique namespace (a valid prefix per the WP plugin guidelines).

// Prevent direct access.
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Class Replay_Store
 *
 * Provides atomic replay protection for SAML request IDs and assertion IDs.
 *
 * @since 1.4.0
 */
class Replay_Store {

	/**
	 * Get the full table name including WordPress prefix.
	 *
	 * @since 1.4.0
	 *
	 * @return string Table name.
	 */
	public static function table_name(): string {
		global $wpdb;
		return $wpdb->prefix . 'oasso_replay_ids';
	}

	/**
	 * Create the replay store table.
	 *
	 * Called during plugin activation.
	 *
	 * @since 1.4.0
	 *
	 * @return void
	 */
	public static function create_table(): void {
		global $wpdb;

		$table   = self::table_name();
		$charset = $wpdb->get_charset_collate();

		$sql = "CREATE TABLE {$table} (
			id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
			id_hash VARCHAR(64) NOT NULL,
			expires_at INT UNSIGNED NOT NULL,
			PRIMARY KEY  (id),
			UNIQUE KEY id_hash (id_hash),
			KEY expires_at (expires_at)
		) {$charset};";

		require_once ABSPATH . 'wp-admin/includes/upgrade.php';
		dbDelta( $sql );
	}

	/**
	 * Atomically consume an ID (request ID or assertion ID).
	 *
	 * Attempts to INSERT a row with the hashed ID. If the row already
	 * exists (UNIQUE constraint violation), the ID has been consumed
	 * and this method returns false.
	 *
	 * @since 1.4.0
	 *
	 * @param string $id  The raw ID to consume (request ID or assertion ID).
	 * @param int    $ttl Time-to-live in seconds.
	 *
	 * @return bool True if the ID was successfully consumed (first use),
	 *              false if it was already consumed (replay).
	 */
	public static function consume( string $id, int $ttl ): bool {
		global $wpdb;

		if ( ! $wpdb ) {
			return true; // No database available (e.g., unit tests) — allow.
		}

		$table   = self::table_name();
		$id_hash = hash( 'sha256', $id );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$result = $wpdb->query(
			$wpdb->prepare(
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Table name is safe.
				"INSERT IGNORE INTO {$table} (id_hash, expires_at) VALUES (%s, %d)",
				$id_hash,
				time() + $ttl
			)
		);

		// $result === 1 means the row was inserted (first use).
		// $result === 0 means duplicate (already consumed).
		return 1 === (int) $result;
	}

	/**
	 * Check whether an ID has been consumed without consuming it.
	 *
	 * @since 1.4.0
	 *
	 * @param string $id The raw ID to check.
	 *
	 * @return bool True if the ID exists (has been consumed).
	 */
	public static function exists( string $id ): bool {
		global $wpdb;

		if ( ! $wpdb ) {
			return false; // No database available (e.g., unit tests).
		}

		$table   = self::table_name();
		$id_hash = hash( 'sha256', $id );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$count = $wpdb->get_var(
			$wpdb->prepare(
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Table name is safe.
				"SELECT COUNT(*) FROM {$table} WHERE id_hash = %s AND expires_at > %d",
				$id_hash,
				time()
			)
		);

		return (int) $count > 0;
	}

	/**
	 * Delete an ID from the replay store.
	 *
	 * Used to consume a request ID after the corresponding response
	 * has been validated, preventing the same request ID from being
	 * accepted again.
	 *
	 * @since 1.4.8
	 *
	 * @param string $id The raw ID to delete.
	 *
	 * @return bool True if a row was deleted, false otherwise.
	 */
	public static function delete( string $id ): bool {
		global $wpdb;

		if ( ! $wpdb ) {
			return false;
		}

		$table   = self::table_name();
		$id_hash = hash( 'sha256', $id );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$result = $wpdb->query(
			$wpdb->prepare(
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Table name is safe.
				"DELETE FROM {$table} WHERE id_hash = %s",
				$id_hash
			)
		);

		return (int) $result > 0;
	}

	/**
	 * Delete expired entries from the replay store.
	 *
	 * Called by the scheduled cleanup cron event.
	 *
	 * @since 1.4.0
	 *
	 * @return int Number of rows deleted.
	 */
	public static function cleanup(): int {
		global $wpdb;

		$table = self::table_name();

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		return (int) $wpdb->query(
			$wpdb->prepare(
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Table name is safe.
				"DELETE FROM {$table} WHERE expires_at < %d",
				time()
			)
		);
	}

	/**
	 * Drop the replay store table.
	 *
	 * Called during plugin uninstallation.
	 *
	 * @since 1.4.0
	 *
	 * @return void
	 */
	public static function drop_table(): void {
		global $wpdb;

		$table = self::table_name();

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery,WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Table name is safe.
		$wpdb->query( "DROP TABLE IF EXISTS {$table}" );
	}
}
