<?php
/**
 * Debug Log viewer.
 *
 * Displays SAML event log entries for troubleshooting and provides
 * a button to clear the log.
 *
 * @package OpenAccessSSO
 * @since   1.0.0
 */

// Prevent direct access.
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound -- View partials are include()d inside Admin render methods; their variables are method-scoped locals, not globals.

if ( ! current_user_can( 'manage_options' ) ) {
	return;
}

$debug_enabled = oasso_get_setting( 'debug_mode', false );
$log_entries   = \OpenAccessSSO\Debug_Logger::get_log();

// Show most recent entries first.
$log_entries = array_reverse( $log_entries );
?>

<div class="wrap oasso-debug-log">

	<h2><?php esc_html_e( 'Debug Log', 'open-access-sso' ); ?></h2>

	<p class="description">
		<?php esc_html_e( 'A short, rolling record of SAML events for troubleshooting failed logins and configuration issues. The log is kept in the database, not in wp-content/debug.log. Times are shown in UTC.', 'open-access-sso' ); ?>
	</p>

	<?php if ( ! $debug_enabled ) : ?>
		<div class="notice notice-warning">
			<p><?php esc_html_e( 'Debug logging is turned off, so no new events are being recorded. Enable "Debug Mode" in the plugin settings to start capturing events. Any entries below are from a previous session.', 'open-access-sso' ); ?></p>
		</div>
	<?php endif; ?>

	<?php if ( ! empty( $log_entries ) ) : ?>

		<form method="post" action="" style="margin-bottom: 16px;">
			<?php wp_nonce_field( 'oasso-clear-debug-log' ); ?>
			<input type="hidden" name="oasso_action" value="clear_debug_log" />
			<?php submit_button( __( 'Clear Log', 'open-access-sso' ), 'delete', 'submit', false ); ?>
		</form>

		<table class="widefat striped">
			<thead>
				<tr>
					<th><?php esc_html_e( 'Time (UTC)', 'open-access-sso' ); ?></th>
					<th><?php esc_html_e( 'Event', 'open-access-sso' ); ?></th>
					<th><?php esc_html_e( 'Message', 'open-access-sso' ); ?></th>
					<th><?php esc_html_e( 'IP', 'open-access-sso' ); ?></th>
					<th><?php esc_html_e( 'Context', 'open-access-sso' ); ?></th>
				</tr>
			</thead>
			<tbody>
				<?php foreach ( $log_entries as $index => $entry ) : ?>
					<tr>
						<td><?php echo esc_html( $entry['time'] ?? '' ); ?></td>
						<td><code><?php echo esc_html( $entry['event'] ?? '' ); ?></code></td>
						<td><?php echo esc_html( $entry['message'] ?? '' ); ?></td>
						<td><?php echo esc_html( $entry['ip'] ?? '' ); ?></td>
						<td>
							<?php if ( ! empty( $entry['context'] ) ) : ?>
								<details>
									<summary><?php esc_html_e( 'Show details', 'open-access-sso' ); ?></summary>
									<pre style="white-space: pre-wrap; word-wrap: break-word; max-width: 400px; font-size: 12px;"><?php echo esc_html( wp_json_encode( $entry['context'], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES ) ); ?></pre>
								</details>
							<?php else : ?>
								&mdash;
							<?php endif; ?>
						</td>
					</tr>
				<?php endforeach; ?>
			</tbody>
		</table>

		<p class="description">
			<?php
			echo esc_html(
				sprintf(
				/* translators: %d: number of log entries */
					__( 'Showing %d log entries (most recent first). Maximum 200 entries are retained.', 'open-access-sso' ),
					count( $log_entries )
				)
			);
			?>
		</p>

	<?php else : ?>
		<p><?php esc_html_e( 'No log entries yet.', 'open-access-sso' ); ?></p>
	<?php endif; ?>

</div>
