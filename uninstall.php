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
		"DELETE FROM {$wpdb->postmeta} WHERE meta_key LIKE %s",
		'_oasso_%'
	)
);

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
