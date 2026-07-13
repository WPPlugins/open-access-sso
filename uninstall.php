<?php
/**
 * Open Access SSO — Uninstall handler.
 *
 * Executed by WordPress when the plugin is deleted through the admin UI.
 * Removes every trace of plugin data from the database so the site is
 * left clean.
 *
 * @package OpenAccessSSO
 * @since   1.0.0
 */

// Safety check — only run when called by WordPress's uninstall routine.
if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	die;
}

global $wpdb;

/*
|--------------------------------------------------------------------------
| A3 (2.4.0): restore relocated media BEFORE purging plugin data
|--------------------------------------------------------------------------
| Relocated files live in uploads/oasso-private/<token>/ and are only
| reachable through the plugin's gateway. Restore them to their original
| paths so uninstalling leaves plain working WordPress media. Best-effort
| and time-budgeted: failures keep their _oasso_token meta (excluded from
| the purge below) and are listed in a plain-text rescue manifest, so
| nothing is ever orphaned — re-running deletion, or reinstalling the
| plugin, resumes the restore. Large libraries should use the batched
| "Restore all relocated media" button before uninstalling (readme FAQ).
|
| The plugin's main file is NOT loaded during uninstall, so classes must be
| required directly rather than relying on the Composer classmap autoloader
| (which is only wired up in open-access-sso.php). Media_Relocator::restore()
| calls Media_Restriction::reset_url_caches() and Hook_API::fire_media_restored()
| — both classes (and Media_Restriction's Module_Interface dependency) are
| required below so that call chain resolves instead of fataling. No hook
| listeners are registered in this context (Audit_Log::init() never runs
| here), so firing those actions is inert — safe by construction, not by
| coincidence.
*/

require_once __DIR__ . '/includes/interface-module.php';
require_once __DIR__ . '/includes/class-hook-api.php';
require_once __DIR__ . '/includes/class-media-restriction.php';
// helpers.php + Debug_Logger: Media_Relocator's fail-safe boundaries call
// record_exception() → Debug_Logger::log() → oasso_get_setting() when a
// hostile host throws mid-restore. Without these, the boundary itself
// would fatal with "Class not found" and abort the uninstall BEFORE the
// rescue manifest — the exact failure the boundary exists to prevent.
require_once __DIR__ . '/includes/helpers.php';
require_once __DIR__ . '/includes/class-debug-logger.php';
require_once __DIR__ . '/includes/class-media-relocator.php';

// Finding E3: clamp the restore budget to the host's execution-time limit
// minus a safety margin, never less than 10s (small hosts still get some
// work done) and never more than 45s. ini_get() returns '0' (cast to int 0)
// or false when there is no time limit configured — treat that as "give it
// the full 45s ceiling" rather than feeding a negative number through
// max( 10, ... ) and silently landing on the 10s floor regardless of host.
$oasso_max_exec_time  = (int) ini_get( 'max_execution_time' );
$oasso_restore_budget = 0 === $oasso_max_exec_time ? 45 : min( 45, max( 10, $oasso_max_exec_time - 5 ) );

$oasso_uninstall_result = \OpenAccessSSO\Media_Relocator::uninstall_restore_all( $oasso_restore_budget );
if ( ! empty( $oasso_uninstall_result['remaining'] ) ) {
	$oasso_manifest_name = \OpenAccessSSO\Media_Relocator::write_rescue_manifest( $oasso_uninstall_result['remaining'] );
	// phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- uninstall context has no UI; this plus the manifest is the only trace.
	error_log( 'Open Access SSO uninstall: ' . count( $oasso_uninstall_result['remaining'] ) . ' relocated media file(s) could not be restored; see uploads/oasso-private/' . $oasso_manifest_name . '. Re-running plugin deletion resumes the restore.' );
} else {
	// Fully restored: clean up our own stubs and any stale rescue-manifest
	// from an earlier failed uninstall attempt, then remove the now-empty
	// private root. Never touches user files — only index.php/.htaccess
	// stubs and manifest text files we wrote ourselves (Minor #8).
	//
	// Scan-first ordering (final-review wave 2): the root may still hold
	// content the restore pass knows nothing about — e.g. an orphan token
	// dir the admin never swept, which can contain the only surviving copy
	// of protected bytes. The old strip-then-rmdir order deleted the deny
	// .htaccess from a root whose rmdir was about to fail, leaving those
	// bytes shielded by nothing. Stubs are stripped ONLY when nothing but
	// stubs remains; otherwise everything (including the .htaccess shield)
	// is left exactly as-is.
	$oasso_private_root = \OpenAccessSSO\Media_Relocator::private_root();
	if ( is_dir( $oasso_private_root ) ) {
		$oasso_stub_names = array( 'index.php', '.htaccess' );
		foreach ( glob( $oasso_private_root . '/rescue-manifest-*.txt' ) ?: array() as $oasso_stale_manifest ) {
			$oasso_stub_names[] = basename( $oasso_stale_manifest );
		}
		// scandir (not glob) so dotfiles are seen — a leftover hidden file
		// still counts as "something we don't own" and blocks the cleanup.
		$oasso_leftovers = array_diff(
			scandir( $oasso_private_root ) ?: array(),
			array( '.', '..' ),
			$oasso_stub_names
		);
		if ( array() === $oasso_leftovers ) {
			foreach ( $oasso_stub_names as $oasso_stub_name ) {
				// phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink
				@unlink( $oasso_private_root . '/' . $oasso_stub_name ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.unlink_unlink
			}
			@rmdir( $oasso_private_root ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_system_operations_rmdir -- fails safely if anything appeared meanwhile.
		}
	}
}

/*
|--------------------------------------------------------------------------
| Remove all plugin options + transients (oasso_*, _transient_oasso_*)
|--------------------------------------------------------------------------
| Transients are stored in wp_options under the `_transient_<name>` and
| `_transient_timeout_<name>` keys, so a plain `oasso_%` LIKE doesn't catch
| them. Pre-1.5.7 every per-request transient (`oasso_req_<id>`) leaked here
| — they expire on read but WP doesn't garbage-collect on uninstall, so a
| busy site could leave hundreds of `_transient_oasso_req_*` rows behind.
| Other plugin-set transients also covered: `oasso_media_flush_needed`,
| `oasso_decrypt_failed_<key>`, `oasso_bypass_rl_<md5>`.
*/

// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
$wpdb->query(
	$wpdb->prepare(
		"DELETE FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s OR option_name LIKE %s",
		'oasso_%',
		$wpdb->esc_like( '_transient_oasso_' ) . '%',
		$wpdb->esc_like( '_transient_timeout_oasso_' ) . '%'
	)
);

/*
|--------------------------------------------------------------------------
| Remove all plugin post meta (_oasso_*)
|--------------------------------------------------------------------------
*/

// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
$wpdb->query(
	$wpdb->prepare(
		"DELETE FROM {$wpdb->postmeta} WHERE meta_key LIKE %s AND meta_key != '_oasso_token'",
		'_oasso_%'
	)
);
// _oasso_token rows only still exist for files whose restore failed above —
// they are the recovery pointer (reinstall resumes) and cost one row each.
// When the restore completed, no _oasso_token rows remain and this exclusion
// is a no-op, preserving the clean-uninstall contract.

/*
|--------------------------------------------------------------------------
| Remove all plugin term meta (_oasso_*)
|
| Page & content restriction stores _oasso_restrict_roles /
| _oasso_restrict_sso_only on terms (categories, tags, custom taxonomies).
|--------------------------------------------------------------------------
*/

// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
$wpdb->query(
	$wpdb->prepare(
		"DELETE FROM {$wpdb->termmeta} WHERE meta_key LIKE %s",
		'_oasso_%'
	)
);

/*
|--------------------------------------------------------------------------
| Remove all plugin user meta (oasso_*)
|--------------------------------------------------------------------------
*/

// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
$wpdb->query(
	$wpdb->prepare(
		"DELETE FROM {$wpdb->usermeta} WHERE meta_key LIKE %s",
		'oasso_%'
	)
);

/*
|--------------------------------------------------------------------------
| Drop custom tables (oasso_audit_log)
|--------------------------------------------------------------------------
*/

// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery.SchemaChange -- Dropping the plugin's own tables is the explicit job of uninstall.php.
$wpdb->query( "DROP TABLE IF EXISTS {$wpdb->prefix}oasso_audit_log" );
// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery.SchemaChange -- Dropping the plugin's own tables is the explicit job of uninstall.php.
$wpdb->query( "DROP TABLE IF EXISTS {$wpdb->prefix}oasso_replay_ids" );

/*
|--------------------------------------------------------------------------
| Unschedule cron events
|--------------------------------------------------------------------------
*/

wp_clear_scheduled_hook( 'oasso_cleanup_replay_cache' );
wp_clear_scheduled_hook( 'oasso_cert_check' );
wp_clear_scheduled_hook( 'oasso_cert_grace_check' );
wp_clear_scheduled_hook( 'oasso_audit_cleanup' );

/*
|--------------------------------------------------------------------------
| Note: protected uploads directory (wp-content/uploads/oasso-protected/)
| is intentionally NOT deleted to preserve user files. Admins can remove
| it manually after uninstall.
|--------------------------------------------------------------------------
*/
