<?php
/**
 * Audit Log Module.
 *
 * Provides always-on (when enabled) database-backed audit logging for all
 * SSO login events: successful logins, failures, role changes, denials,
 * and logouts. Includes query, prune, and CSV export capabilities.
 *
 * @package OpenAccessSSO
 * @since   1.1.0
 */

namespace OpenAccessSSO; // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedNamespaceFound -- OpenAccessSSO is the plugin's unique namespace (a valid prefix per the WP plugin guidelines).

// Prevent direct access.
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Class Audit_Log
 *
 * Database-backed audit trail for SSO events. Logs are stored in a custom
 * table and can be queried, pruned by age/row-cap, and exported to CSV.
 *
 * @since 1.1.0
 */
class Audit_Log implements Module_Interface {

	/**
	 * Cached user roles captured before Role Mapper applies changes.
	 *
	 * Used to detect role changes by comparing pre-login roles with
	 * post-login roles.
	 *
	 * @since 1.1.0
	 * @var array|null
	 */
	private $pre_login_roles = null;

	/*
	|----------------------------------------------------------------------
	| Module Interface
	|----------------------------------------------------------------------
	*/

	/**
	 * Initialise the module by registering WordPress hooks.
	 *
	 * @since 1.1.0
	 *
	 * @return void
	 */
	public function init(): void {
		// Capture roles BEFORE the role mapper applies changes.
		add_action( 'oasso_role_resolved', array( $this, 'on_role_resolved' ), 10, 5 );

		// Log successful logins and role changes.
		add_action( 'oasso_post_login', array( $this, 'on_post_login' ), 10, 5 );

		// Log login failures.
		add_action( 'oasso_login_failed', array( $this, 'on_login_failed' ), 10, 3 );

		// Log rotations vetoed by certificate pinning.
		add_action( 'oasso_cert_rotation_blocked', array( $this, 'on_cert_rotation_blocked' ), 10, 3 );

		// Log explicit pin-anchor changes (trust transitions).
		add_action( 'oasso_cert_pin_changed', array( $this, 'on_cert_pin_changed' ), 10, 4 );

		// Log private paths stripped during attachment-meta normalization.
		add_action( 'oasso_media_meta_normalization_failed', array( $this, 'on_media_meta_normalization_failed' ), 10, 1 );

		// Log automatic relocation/restore failures surfaced by recompute() (A3 task 4).
		add_action( 'oasso_media_relocation_failed', array( $this, 'on_media_relocation_failed' ), 10, 2 );
		add_action( 'oasso_media_restore_failed', array( $this, 'on_media_restore_failed' ), 10, 2 );

		// A3 task 7: every relocation mutation and admin migration action
		// leaves an audit trail (thin producers → subscriber pattern, same as
		// the task 3/4 events above; tokens themselves are never logged).
		add_action( 'oasso_media_relocated', array( $this, 'on_media_relocated' ), 10, 1 );
		add_action( 'oasso_media_restored', array( $this, 'on_media_restored' ), 10, 1 );
		add_action( 'oasso_media_source_residue', array( $this, 'on_media_source_residue' ), 10, 2 );
		add_action( 'oasso_media_source_residue_cleaned', array( $this, 'on_media_source_residue_cleaned' ), 10, 2 );
		add_action( 'oasso_media_orphans_swept', array( $this, 'on_media_orphans_swept' ), 10, 1 );
		add_action( 'oasso_media_bulk_relocation_completed', array( $this, 'on_media_bulk_relocation_completed' ), 10, 1 );

		// Observe login denial (filter — returns value unchanged).
		add_filter( 'oasso_allow_login', array( $this, 'on_allow_login_check' ), 999, 4 );

		// Log SSO user logouts. Priority 5 is load-bearing, not cosmetic:
		// Login_Handler::handle_logout() is registered on the same hook at the
		// default 10 and calls exit() to redirect the browser to the IdP when
		// SP-initiated SLO is armed. Anything ordered after it never runs, so
		// auditing has to happen first or enabling SLO silently loses the row.
		add_action( 'wp_logout', array( $this, 'on_logout' ), 5, 1 );

		// Cron: prune old audit entries.
		add_action( 'oasso_audit_cleanup', array( __CLASS__, 'prune' ) );

		// Schedule daily cleanup if not already scheduled.
		if ( ! wp_next_scheduled( 'oasso_audit_cleanup' ) ) {
			wp_schedule_event( time(), 'daily', 'oasso_audit_cleanup' );
		}
	}

	/**
	 * Check whether the module can run in the current environment.
	 *
	 * The audit log has no external dependencies and is always available
	 * when enabled.
	 *
	 * @since 1.1.0
	 *
	 * @return bool Always true.
	 */
	public function is_available(): bool {
		return true;
	}

	/**
	 * Return the unique slug for this module.
	 *
	 * @since 1.1.0
	 *
	 * @return string Module slug.
	 */
	public function get_slug(): string {
		return 'audit_log';
	}

	/*
	|----------------------------------------------------------------------
	| Table Management
	|----------------------------------------------------------------------
	*/

	/**
	 * Return the full table name including the WordPress prefix.
	 *
	 * @since 1.1.0
	 *
	 * @return string Table name.
	 */
	public static function table_name(): string {
		global $wpdb;

		return $wpdb->prefix . 'oasso_audit_log';
	}

	/**
	 * Create the audit log table using dbDelta.
	 *
	 * Safe to call multiple times — dbDelta handles schema updates.
	 *
	 * @since 1.1.0
	 *
	 * @return void
	 */
	public static function create_table(): void {
		global $wpdb;

		$table   = self::table_name();
		$charset = $wpdb->get_charset_collate();

		$sql = "CREATE TABLE {$table} (
			id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
			event_type VARCHAR(50) NOT NULL,
			user_id BIGINT UNSIGNED NOT NULL DEFAULT 0,
			username VARCHAR(100) NOT NULL DEFAULT '',
			idp_slug VARCHAR(100) NOT NULL DEFAULT '',
			ip_address VARCHAR(45) NOT NULL DEFAULT '',
			message TEXT NOT NULL,
			context LONGTEXT,
			created_at DATETIME NOT NULL,
			PRIMARY KEY  (id),
			KEY event_type (event_type),
			KEY user_id (user_id),
			KEY idp_slug (idp_slug),
			KEY created_at (created_at)
		) {$charset};";

		require_once ABSPATH . 'wp-admin/includes/upgrade.php';
		dbDelta( $sql );
	}

	/**
	 * Drop the audit log table.
	 *
	 * Used during uninstall for full cleanup.
	 *
	 * @since 1.1.0
	 *
	 * @return void
	 */
	public static function drop_table(): void {
		global $wpdb;

		$table = self::table_name();

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$wpdb->query( "DROP TABLE IF EXISTS {$table}" );
	}

	/*
	|----------------------------------------------------------------------
	| Logging
	|----------------------------------------------------------------------
	*/

	/**
	 * Insert an audit log entry.
	 *
	 * Captures user_id and username from the current WordPress user unless
	 * overridden via the $context array. IP address is read from the
	 * server environment.
	 *
	 * @since 1.1.0
	 *
	 * @param string $event_type Short event identifier (e.g. 'login_success').
	 * @param string $message    Human-readable description.
	 * @param array  $context    Optional. Additional data — may include
	 *                           'user_id', 'username', 'idp_slug' overrides
	 *                           and any extra data stored as JSON.
	 *
	 * @return void
	 */
	public static function log( string $event_type, string $message, array $context = array() ): void {
		global $wpdb;

		$current_user = wp_get_current_user();

		$user_id  = $context['user_id'] ?? ( $current_user->ID ?? 0 );
		$username = $context['username']
			?? $context['email']
			?? $context['name_id']
			?? ( $current_user->user_login ?? '' );
		$idp_slug = $context['idp_slug'] ?? '';

		// Remove override keys from context before JSON encoding.
		$extra = $context;
		unset( $extra['user_id'], $extra['username'], $extra['email'], $extra['name_id'], $extra['idp_slug'] );

		$ip_address = isset( $_SERVER['REMOTE_ADDR'] )
			? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) )
			: '';

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$wpdb->insert(
			self::table_name(),
			array(
				'event_type' => sanitize_text_field( $event_type ),
				'user_id'    => absint( $user_id ),
				'username'   => sanitize_text_field( $username ),
				'idp_slug'   => sanitize_text_field( $idp_slug ),
				'ip_address' => sanitize_text_field( $ip_address ),
				'message'    => sanitize_text_field( $message ),
				'context'    => wp_json_encode( $extra ),
				'created_at' => current_time( 'mysql', true ),
			),
			array( '%s', '%d', '%s', '%s', '%s', '%s', '%s', '%s' )
		);
	}

	/*
	|----------------------------------------------------------------------
	| Querying
	|----------------------------------------------------------------------
	*/

	/**
	 * Query audit log entries with filtering, pagination, and ordering.
	 *
	 * @since 1.1.0
	 *
	 * @param array $args {
	 *     Optional. Query arguments.
	 *
	 *     @type string $event_type Filter by event type.
	 *     @type int    $user_id    Filter by user ID.
	 *     @type string $idp_slug   Filter by IdP slug.
	 *     @type string $search     Search username and message fields.
	 *     @type string $date_from  Entries on or after this datetime (UTC).
	 *     @type string $date_to    Entries on or before this datetime (UTC).
	 *     @type int    $per_page   Results per page. Default 50.
	 *     @type int    $page       Page number. Default 1.
	 *     @type string $orderby    Column to order by. Default 'created_at'.
	 *     @type string $order      ASC or DESC. Default 'DESC'.
	 * }
	 *
	 * @return array{items: array, total: int} Query results with total count.
	 */
	public static function query( array $args = array() ): array {
		global $wpdb;

		$table = self::table_name();

		$defaults = array(
			'event_type' => '',
			'user_id'    => 0,
			'idp_slug'   => '',
			'search'     => '',
			'date_from'  => '',
			'date_to'    => '',
			'per_page'   => 50,
			'page'       => 1,
			'orderby'    => 'created_at',
			'order'      => 'DESC',
		);

		$args = wp_parse_args( $args, $defaults );

		// Build WHERE clauses.
		$where  = array();
		$values = array();

		if ( ! empty( $args['event_type'] ) ) {
			$where[]  = 'event_type = %s';
			$values[] = $args['event_type'];
		}

		if ( ! empty( $args['user_id'] ) ) {
			$where[]  = 'user_id = %d';
			$values[] = absint( $args['user_id'] );
		}

		if ( ! empty( $args['idp_slug'] ) ) {
			$where[]  = 'idp_slug = %s';
			$values[] = $args['idp_slug'];
		}

		if ( ! empty( $args['search'] ) ) {
			$like     = '%' . $wpdb->esc_like( $args['search'] ) . '%';
			$where[]  = '(username LIKE %s OR message LIKE %s)';
			$values[] = $like;
			$values[] = $like;
		}

		if ( ! empty( $args['date_from'] ) ) {
			$where[]  = 'created_at >= %s';
			$values[] = $args['date_from'];
		}

		if ( ! empty( $args['date_to'] ) ) {
			$where[]  = 'created_at <= %s';
			$values[] = $args['date_to'];
		}

		$where_sql = ! empty( $where ) ? 'WHERE ' . implode( ' AND ', $where ) : '';

		// Whitelist orderby columns.
		$allowed_orderby = array( 'id', 'event_type', 'user_id', 'username', 'idp_slug', 'created_at' );
		$orderby         = in_array( $args['orderby'], $allowed_orderby, true ) ? $args['orderby'] : 'created_at';
		$order           = 'ASC' === strtoupper( $args['order'] ) ? 'ASC' : 'DESC';

		// Count total matching rows.
		$count_sql = "SELECT COUNT(*) FROM {$table} {$where_sql}";

		if ( ! empty( $values ) ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter -- $count_sql is composed from internal table name + safe WHERE built locally; user values bind via $wpdb->prepare().
			$total = (int) $wpdb->get_var( $wpdb->prepare( $count_sql, $values ) );
		} else {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter -- $count_sql is composed from internal table name + safe WHERE built locally; no user values when $values is empty.
			$total = (int) $wpdb->get_var( $count_sql );
		}

		// Fetch paginated results.
		$per_page = max( 1, absint( $args['per_page'] ) );
		$page     = max( 1, absint( $args['page'] ) );
		$offset   = ( $page - 1 ) * $per_page;

		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$select_sql = "SELECT * FROM {$table} {$where_sql} ORDER BY {$orderby} {$order} LIMIT %d OFFSET %d";

		$select_values   = array_merge( $values, array( $per_page, $offset ) );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter -- $select_sql is composed from internal table name + whitelisted orderby/order; user values bind via $wpdb->prepare().
		$items = $wpdb->get_results( $wpdb->prepare( $select_sql, $select_values ), ARRAY_A );

		return array(
			'items' => is_array( $items ) ? $items : array(),
			'total' => $total,
		);
	}

	/*
	|----------------------------------------------------------------------
	| Maintenance
	|----------------------------------------------------------------------
	*/

	/**
	 * Prune old audit log entries.
	 *
	 * Deletes entries older than the configured retention period AND enforces
	 * the maximum row cap by removing the oldest excess rows.
	 *
	 * @since 1.1.0
	 *
	 * @return int Number of rows deleted.
	 */
	public static function prune(): int {
		global $wpdb;

		$table   = self::table_name();
		$deleted = 0;

		// 1. Delete entries older than retention period.
		$retention_days = (int) oasso_get_setting( 'audit_retention_days', 90 );

		if ( $retention_days > 0 ) {
			$cutoff = gmdate( 'Y-m-d H:i:s', time() - ( $retention_days * DAY_IN_SECONDS ) );

			// phpcs:disable WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- $table is $wpdb->prefix . 'oasso_audit_log' (internal); $cutoff binds via prepare().
			$deleted += (int) $wpdb->query(
				$wpdb->prepare( "DELETE FROM {$table} WHERE created_at < %s", $cutoff )
			);
			// phpcs:enable WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		}

		// 2. Enforce max rows cap by deleting oldest excess rows.
		$max_rows = (int) oasso_get_setting( 'audit_max_rows', 10000 );

		if ( $max_rows > 0 ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- $table is $wpdb->prefix . 'oasso_audit_log' (internal); query is parameterless.
			$current_count = (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$table}" );

			$excess = $current_count - $max_rows;

			if ( $excess > 0 ) {
				// phpcs:disable WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- $table is $wpdb->prefix . 'oasso_audit_log' (internal); $excess binds via prepare().
				$deleted += (int) $wpdb->query(
					$wpdb->prepare(
						"DELETE FROM {$table} ORDER BY created_at ASC LIMIT %d",
						$excess
					)
				);
				// phpcs:enable WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
			}
		}

		return $deleted;
	}

	/*
	|----------------------------------------------------------------------
	| Export
	|----------------------------------------------------------------------
	*/

	/**
	 * Export audit log entries as a CSV string.
	 *
	 * Uses the same filtering as {@see query()} but removes the pagination
	 * limit so all matching rows are included.
	 *
	 * @since 1.1.0
	 *
	 * @param array $args Optional. Same arguments as {@see query()} except
	 *                    per_page and page are ignored.
	 *
	 * @return string CSV-formatted string.
	 */
	public static function export_csv( array $args = array() ): string {
		// Export in batches to avoid memory exhaustion.
		$args['per_page'] = 500;
		$args['page']     = 1;

		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Using php://temp as an in-memory/overflow-to-tempfile stream buffer for batched CSV building; WP_Filesystem does not support PHP stream wrappers and would require holding all rows in memory.
		$output = fopen( 'php://temp', 'r+' );

		// Header row.
		fputcsv( $output, array( 'ID', 'Event Type', 'User ID', 'Username', 'IdP Slug', 'IP Address', 'Message', 'Context', 'Created At' ) );

		do {
			$result = self::query( $args );
			$rows   = $result['items'] ?? array();

			foreach ( $rows as $row ) {
				// Neutralise spreadsheet formula triggers in every data cell before
				// writing — username/message/context can carry IdP-controlled values
				// (CSV injection, CWE-1236). String callable resolves to the global
				// helper from inside this namespace. See oasso_csv_neutralize_cell().
				fputcsv( $output, array_map( '\\oasso_csv_neutralize_cell', array(
					$row['id'],
					$row['event_type'],
					$row['user_id'],
					$row['username'],
					$row['idp_slug'],
					$row['ip_address'],
					$row['message'],
					$row['context'],
					$row['created_at'],
				) ) );
			}

			++$args['page'];
		} while ( ! empty( $rows ) );

		rewind( $output );
		$csv = stream_get_contents( $output );
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Closing the php://temp stream opened above; WP_Filesystem does not manage PHP stream resources.
		fclose( $output );

		return $csv;
	}

	/*
	|----------------------------------------------------------------------
	| Event Handlers
	|----------------------------------------------------------------------
	*/

	/**
	 * Capture user roles before the Role Mapper applies changes.
	 *
	 * Hooked to `oasso_role_resolved` at priority 10 so it runs before role
	 * assignment. Stores the user's current roles for later comparison in
	 * {@see on_post_login()}.
	 *
	 * @since 1.1.0
	 *
	 * @param \WP_User $user            The WordPress user object.
	 * @param array    $saml_attributes Parsed SAML assertion attributes.
	 * @param array    $resolved_roles  Roles determined by the mapping engine.
	 * @param string   $idp_slug        Slug of the Identity Provider.
	 * @param array    $idp_config      Full IdP configuration array.
	 *
	 * @return void
	 */
	public function on_role_resolved( \WP_User $user, array $saml_attributes, array $resolved_roles, string $idp_slug, array $idp_config ): void {
		$this->pre_login_roles = $user->roles;
	}

	/**
	 * Log a successful SSO login and detect role changes.
	 *
	 * Hooked to `oasso_post_login` at priority 10. After logging the
	 * login_success event, compares the pre-login roles (captured by
	 * {@see on_role_resolved()}) with the user's current roles to detect
	 * and log any role_changed events.
	 *
	 * @since 1.1.0
	 *
	 * @param \WP_User $user            The WordPress user object.
	 * @param array    $saml_attributes Parsed SAML assertion attributes.
	 * @param bool     $is_new_user     True if the user account was just created.
	 * @param string   $idp_slug        Slug of the Identity Provider.
	 * @param array    $idp_config      Full IdP configuration array.
	 *
	 * @return void
	 */
	public function on_post_login( \WP_User $user, array $saml_attributes, bool $is_new_user, string $idp_slug, array $idp_config ): void {
		$context = array(
			'user_id'     => $user->ID,
			'username'    => $user->user_login,
			'idp_slug'    => $idp_slug,
			'is_new_user' => $is_new_user,
		);

		self::log( 'login_success', sprintf( 'User "%s" logged in via SSO.', $user->user_login ), $context );

		// Detect role changes.
		if ( null !== $this->pre_login_roles ) {
			// Refresh user object to get current roles after role mapper.
			$refreshed_user = get_user_by( 'id', $user->ID );

			if ( $refreshed_user ) {
				$old_roles = $this->pre_login_roles;
				$new_roles = $refreshed_user->roles;

				sort( $old_roles );
				sort( $new_roles );

				if ( $old_roles !== $new_roles ) {
					$roles_added   = array_values( array_diff( $new_roles, $old_roles ) );
					$roles_removed = array_values( array_diff( $old_roles, $new_roles ) );

					$change_context = array(
						'user_id'       => $user->ID,
						'username'      => $user->user_login,
						'idp_slug'      => $idp_slug,
						'old_roles'     => $old_roles,
						'new_roles'     => $new_roles,
						'roles_added'   => $roles_added,
						'roles_removed' => $roles_removed,
					);

					self::log(
						'role_changed',
						sprintf(
							'Roles changed for "%s": [%s] → [%s].',
							$user->user_login,
							implode( ', ', $old_roles ),
							implode( ', ', $new_roles )
						),
						$change_context
					);
				}
			}

			// Reset for next request.
			$this->pre_login_roles = null;
		}
	}

	/**
	 * Log a failed SSO login attempt.
	 *
	 * Hooked to `oasso_login_failed` at priority 10.
	 *
	 * @since 1.1.0
	 *
	 * @param string $error_message Human-readable error description.
	 * @param string $idp_slug      Slug of the Identity Provider.
	 * @param array  $idp_config    Full IdP configuration array.
	 *
	 * @return void
	 */
	public function on_login_failed( string $error_message, string $idp_slug, array $idp_config ): void {
		$context = array(
			'idp_slug'      => $idp_slug,
			'error_message' => $error_message,
		);

		self::log( 'login_failed', sprintf( 'SSO login failed: %s', $error_message ), $context );
	}

	/**
	 * Log a certificate rotation blocked by pinning.
	 *
	 * @since 2.3.0
	 *
	 * @param string $idp_slug         Slug of the Identity Provider.
	 * @param array  $idp_config       Full IdP configuration array (unused; hook-API contract).
	 * @param array  $new_fingerprints Fingerprints of the blocked certificate(s).
	 *
	 * @return void
	 */
	public function on_cert_rotation_blocked( string $idp_slug, array $idp_config, array $new_fingerprints ): void {
		self::log(
			'cert_rotation_blocked_by_pin',
			'Certificate rotation blocked: IdP certificate is pinned. New certificate queued for admin approval.',
			array(
				'idp_slug'     => $idp_slug,
				'fingerprints' => $new_fingerprints,
			)
		);
	}

	/**
	 * Log a certificate-pin anchor change.
	 *
	 * @since 2.3.0
	 *
	 * @param string $idp_slug        Slug of the Identity Provider.
	 * @param array  $idp_config      Full IdP configuration array (unused; hook-API contract).
	 * @param string $old_fingerprint Previous pin anchor ('' if none).
	 * @param string $new_fingerprint New pin anchor ('' if unpinned).
	 *
	 * @return void
	 */
	public function on_cert_pin_changed( string $idp_slug, array $idp_config, string $old_fingerprint, string $new_fingerprint ): void {
		self::log(
			'' === $new_fingerprint ? 'cert_pin_removed' : 'cert_pin_updated',
			'' === $new_fingerprint ? 'Certificate pin removed by admin.' : 'Certificate pin anchored by admin action.',
			array(
				'idp_slug' => $idp_slug,
				'old'      => $old_fingerprint,
				'new'      => $new_fingerprint,
			)
		);
	}

	/**
	 * Log a private path stripped during attachment-meta normalization.
	 *
	 * Fired by the Media_Relocator write-back normalizers when a token-dir
	 * path had to be stripped because the canonical path was unresolvable.
	 *
	 * @since 2.4.0
	 *
	 * @param int $attachment_id The attachment post ID.
	 *
	 * @return void
	 */
	public function on_media_meta_normalization_failed( int $attachment_id ): void {
		self::log(
			'media_meta_normalization_failed',
			'Could not restore the canonical path while sanitizing attachment metadata; the private path was stripped.',
			array( 'attachment_id' => $attachment_id )
		);
	}

	/**
	 * Log an automatic relocation failure surfaced by Media_Relocator::recompute().
	 *
	 * Fired only for real failures (copy/verify or insufficient disk space) —
	 * the file remains at its public URL despite looking protected in the UI.
	 *
	 * @since 2.4.0
	 *
	 * @param int    $attachment_id The attachment post ID.
	 * @param string $code          WP_Error code from Media_Relocator::relocate().
	 *
	 * @return void
	 */
	public function on_media_relocation_failed( int $attachment_id, string $code ): void {
		self::log(
			'media_relocation_failed',
			'Automatic relocation of a protected media file failed — the file is still at its public URL.',
			array(
				'attachment_id' => $attachment_id,
				'code'          => $code,
			)
		);
	}

	/**
	 * Log an automatic restore failure surfaced by Media_Relocator::recompute().
	 *
	 * Fired only when a self-heal restore's copy/verify phase fails — the
	 * file remains served through the gateway instead of its canonical path.
	 *
	 * @since 2.4.0
	 *
	 * @param int    $attachment_id The attachment post ID.
	 * @param string $code          WP_Error code from Media_Relocator::restore().
	 *
	 * @return void
	 */
	public function on_media_restore_failed( int $attachment_id, string $code ): void {
		self::log(
			'media_restore_failed',
			'Restoring a media file to its original path failed; it remains served through the gateway.',
			array(
				'attachment_id' => $attachment_id,
				'code'          => $code,
			)
		);
	}

	/**
	 * Log a media file relocation off the public uploads path.
	 *
	 * @since 2.4.0
	 *
	 * @param int $attachment_id The attachment post ID.
	 *
	 * @return void
	 */
	public function on_media_relocated( int $attachment_id ): void {
		self::log(
			'media_relocated',
			'Protected media file moved off the public uploads path.',
			array( 'attachment_id' => $attachment_id )
		);
	}

	/**
	 * Log a media file restore back to its original uploads path.
	 *
	 * @since 2.4.0
	 *
	 * @param int $attachment_id The attachment post ID.
	 *
	 * @return void
	 */
	public function on_media_restored( int $attachment_id ): void {
		self::log(
			'media_restored',
			'Media file restored to its original uploads path.',
			array( 'attachment_id' => $attachment_id )
		);
	}

	/**
	 * Log detected source residue — a relocated file whose canonical copy
	 * could not be removed and is therefore still publicly accessible.
	 *
	 * @since 2.4.0
	 *
	 * @param int      $attachment_id The attachment post ID.
	 * @param string[] $residue       Uploads-relative leftover paths.
	 *
	 * @return void
	 */
	public function on_media_source_residue( int $attachment_id, array $residue ): void {
		self::log(
			'media_source_residue_detected',
			'Relocated media source could not be removed — file(s) still publicly accessible.',
			array(
				'attachment_id' => $attachment_id,
				'paths'         => $residue,
			)
		);
	}

	/**
	 * Log a confirmed-safe source-residue cleanup (final-review finding B) —
	 * leftover canonical-path copies removed after verifying they matched
	 * the surviving token-dir copy byte-for-byte.
	 *
	 * @since 2.4.0
	 *
	 * @param int      $attachment_id The attachment post ID.
	 * @param string[] $paths         Uploads-relative paths removed.
	 *
	 * @return void
	 */
	public function on_media_source_residue_cleaned( int $attachment_id, array $paths ): void {
		self::log(
			'media_source_residue_cleaned',
			'Leftover public copies of relocated media were removed.',
			array(
				'attachment_id' => $attachment_id,
				'paths'         => $paths,
			)
		);
	}

	/**
	 * Log an orphan relocation-directory sweep.
	 *
	 * @since 2.4.0
	 *
	 * @param int $count Number of orphan directories removed.
	 *
	 * @return void
	 */
	public function on_media_orphans_swept( int $count ): void {
		self::log(
			'media_orphan_dirs_swept',
			'Orphan relocation directories removed.',
			array( 'count' => $count )
		);
	}

	/**
	 * Log the completion of a bulk media relocation migration (queue drained).
	 *
	 * @since 2.4.0
	 *
	 * @param int $processed Number of attachments processed in the final batch.
	 *
	 * @return void
	 */
	public function on_media_bulk_relocation_completed( int $processed ): void {
		self::log(
			'media_bulk_relocation_completed',
			'Bulk media relocation completed.',
			array( 'last_batch' => $processed )
		);
	}

	/**
	 * Observe the allow-login filter and log denials.
	 *
	 * Hooked to `oasso_allow_login` at priority 999 so it runs after all
	 * other filters have made their decision. Logs a login_denied event
	 * when $allow is false. Always returns $allow unchanged.
	 *
	 * @since 1.1.0
	 *
	 * @param bool          $allow           Whether login is allowed.
	 * @param \WP_User|null $user            The WordPress user, or null.
	 * @param array         $saml_attributes Parsed SAML assertion attributes.
	 * @param string        $idp_slug        Slug of the Identity Provider.
	 *
	 * @return bool The unmodified $allow value.
	 */
	public function on_allow_login_check( $allow, $user, array $saml_attributes, string $idp_slug ) {
		if ( ! $allow ) {
			$context = array(
				'idp_slug' => $idp_slug,
			);

			if ( $user instanceof \WP_User ) {
				$context['user_id']  = $user->ID;
				$context['username'] = $user->user_login;
			}

			self::log( 'login_denied', sprintf( 'Login denied for IdP "%s".', $idp_slug ), $context );
		}

		return $allow;
	}

	/**
	 * Log SSO user logouts.
	 *
	 * Only logs the event if the user has the `oasso_idp` user meta key,
	 * indicating they were authenticated via SSO.
	 *
	 * Takes the user ID from the `wp_logout` action rather than looking it up.
	 * WP core's wp_logout() calls wp_set_current_user( 0 ) BEFORE firing the
	 * action, so wp_get_current_user() is always ID 0 here and the previous
	 * lookup could never resolve a user — no logout has ever been audited.
	 * Login_Handler::handle_logout() documents the same trap.
	 *
	 * @since 1.1.0
	 * @since 2.7.1 Takes $user_id from the action instead of the current user.
	 *
	 * @param int $user_id ID of the user logging out, passed by `wp_logout`.
	 *
	 * @return void
	 */
	public function on_logout( $user_id = 0 ): void {
		$user_id = (int) $user_id;

		if ( 0 === $user_id ) {
			return;
		}

		$idp_slug = get_user_meta( $user_id, 'oasso_idp', true );

		if ( empty( $idp_slug ) ) {
			return;
		}

		$user     = get_user_by( 'id', $user_id );
		$username = $user ? $user->user_login : '';

		$context = array(
			'user_id'  => $user_id,
			'username' => $username,
			'idp_slug' => $idp_slug,
		);

		self::log( 'logout', sprintf( 'User "%s" logged out.', $username ), $context );
	}
}
