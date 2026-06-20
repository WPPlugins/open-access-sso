<?php
/**
 * Audit Log view — searchable, filterable SSO event log.
 *
 * @package OpenAccessSSO
 * @since   1.1.0
 */

// Prevent direct access.
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound -- View partials are include()d inside Admin render methods; their variables are method-scoped locals, not globals.

if ( ! current_user_can( 'manage_options' ) ) {
	return;
}

use OpenAccessSSO\Audit_Log;
use OpenAccessSSO\IdP_Config;

// Read filter parameters.
// phpcs:disable WordPress.Security.NonceVerification.Recommended -- Read-only filter params.
$filter_event = isset( $_GET['event_type'] ) ? sanitize_key( $_GET['event_type'] ) : '';
$filter_idp   = isset( $_GET['idp_slug'] ) ? sanitize_key( $_GET['idp_slug'] ) : '';
$filter_from  = isset( $_GET['date_from'] ) ? sanitize_text_field( wp_unslash( $_GET['date_from'] ) ) : '';
$filter_to    = isset( $_GET['date_to'] ) ? sanitize_text_field( wp_unslash( $_GET['date_to'] ) ) : '';
$filter_search = isset( $_GET['search'] ) ? sanitize_text_field( wp_unslash( $_GET['search'] ) ) : '';
$current_page = isset( $_GET['paged'] ) ? max( 1, absint( $_GET['paged'] ) ) : 1;
$per_page     = isset( $_GET['per_page'] ) ? absint( $_GET['per_page'] ) : 50;
if ( ! in_array( $per_page, array( 20, 50, 100 ), true ) ) {
	$per_page = 50;
}
// phpcs:enable WordPress.Security.NonceVerification.Recommended

$query_args = array(
	'event_type' => $filter_event,
	'idp_slug'   => $filter_idp,
	'date_from'  => $filter_from,
	'date_to'    => $filter_to,
	'search'     => $filter_search,
	'per_page'   => $per_page,
	'page'       => $current_page,
);

$result     = Audit_Log::query( $query_args );
$items      = $result['items'];
$total      = $result['total'];
$total_pages = (int) ceil( $total / $per_page );

$event_types = array(
	''              => __( 'All Events', 'open-access-sso' ),
	'login_success' => __( 'Login Success', 'open-access-sso' ),
	'login_failed'  => __( 'Login Failed', 'open-access-sso' ),
	'login_denied'  => __( 'Login Denied', 'open-access-sso' ),
	'logout'        => __( 'Logout', 'open-access-sso' ),
	'role_changed'  => __( 'Role Changed', 'open-access-sso' ),
);

$idp_config = new IdP_Config();
$all_idps   = $idp_config->list_all();

$retention_days = (int) oasso_get_setting( 'audit_retention_days', 90 );
$max_rows       = (int) oasso_get_setting( 'audit_max_rows', 10000 );

$base_url = admin_url( 'admin.php?page=open-access-sso&tab=audit-log' );
?>

<div class="oasso-audit-log">

	<h2><?php esc_html_e( 'SSO Audit Log', 'open-access-sso' ); ?></h2>

	<p class="description">
		<?php esc_html_e( 'A record of SSO logins, logouts, denied attempts, and role changes. Use the filters to narrow the list, then export the filtered results to CSV. Times are shown in UTC.', 'open-access-sso' ); ?>
	</p>

	<!-- Filter Bar -->
	<form method="get" action="<?php echo esc_url( admin_url( 'admin.php' ) ); ?>" class="oasso-audit-filters">
		<input type="hidden" name="page" value="open-access-sso">
		<input type="hidden" name="tab" value="audit-log">

		<select name="event_type">
			<?php foreach ( $event_types as $val => $label ) : ?>
				<option value="<?php echo esc_attr( $val ); ?>" <?php selected( $filter_event, $val ); ?>>
					<?php echo esc_html( $label ); ?>
				</option>
			<?php endforeach; ?>
		</select>

		<select name="idp_slug">
			<option value=""><?php esc_html_e( 'All IdPs', 'open-access-sso' ); ?></option>
			<?php foreach ( $all_idps as $slug => $config ) : ?>
				<option value="<?php echo esc_attr( $slug ); ?>" <?php selected( $filter_idp, $slug ); ?>>
					<?php echo esc_html( $config['name'] ); ?>
				</option>
			<?php endforeach; ?>
		</select>

		<input type="date" name="date_from" value="<?php echo esc_attr( $filter_from ); ?>" placeholder="<?php esc_attr_e( 'From', 'open-access-sso' ); ?>">
		<input type="date" name="date_to" value="<?php echo esc_attr( $filter_to ); ?>" placeholder="<?php esc_attr_e( 'To', 'open-access-sso' ); ?>">
		<input type="text" name="search" value="<?php echo esc_attr( $filter_search ); ?>" placeholder="<?php esc_attr_e( 'Search username or message...', 'open-access-sso' ); ?>">

		<?php submit_button( __( 'Filter', 'open-access-sso' ), 'secondary', 'filter', false ); ?>
	</form>

	<!-- Export CSV -->
	<form method="post" action="<?php echo esc_url( admin_url( 'admin.php' ) ); ?>" style="display:inline-block; margin: 8px 0;">
		<?php wp_nonce_field( 'oasso-export-audit-csv' ); ?>
		<input type="hidden" name="oasso_action" value="export_audit_csv">
		<input type="hidden" name="filter_event_type" value="<?php echo esc_attr( $filter_event ); ?>">
		<input type="hidden" name="filter_idp" value="<?php echo esc_attr( $filter_idp ); ?>">
		<input type="hidden" name="filter_date_from" value="<?php echo esc_attr( $filter_from ); ?>">
		<input type="hidden" name="filter_date_to" value="<?php echo esc_attr( $filter_to ); ?>">
		<input type="hidden" name="filter_search" value="<?php echo esc_attr( $filter_search ); ?>">
		<?php submit_button( __( 'Export CSV', 'open-access-sso' ), 'secondary', 'export', false ); ?>
	</form>

	<p class="description">
		<?php esc_html_e( 'Export downloads every entry that matches the current filters, not just the page shown below.', 'open-access-sso' ); ?>
	</p>

	<p class="description">
		<?php
		printf(
			/* translators: %s: total number of log entries (localized number) */
			esc_html__( '%s entries found.', 'open-access-sso' ),
			esc_html( number_format_i18n( (int) $total ) )
		);
		?>
	</p>

	<!-- Log Table -->
	<table class="widefat striped oasso-audit-table">
		<thead>
			<tr>
				<th><?php esc_html_e( 'Date/Time (UTC)', 'open-access-sso' ); ?></th>
				<th><?php esc_html_e( 'Event', 'open-access-sso' ); ?></th>
				<th><?php esc_html_e( 'User', 'open-access-sso' ); ?></th>
				<th><?php esc_html_e( 'IdP', 'open-access-sso' ); ?></th>
				<th><?php esc_html_e( 'IP Address', 'open-access-sso' ); ?></th>
				<th><?php esc_html_e( 'Message', 'open-access-sso' ); ?></th>
			</tr>
		</thead>
		<tbody>
			<?php if ( empty( $items ) ) : ?>
				<tr>
					<td colspan="6"><?php esc_html_e( 'No audit log entries found.', 'open-access-sso' ); ?></td>
				</tr>
			<?php else : ?>
				<?php foreach ( $items as $entry ) : ?>
					<tr class="oasso-audit-row" data-context="<?php echo esc_attr( $entry['context'] ); ?>">
						<td><?php echo esc_html( $entry['created_at'] ); ?></td>
						<td><code><?php echo esc_html( $entry['event_type'] ); ?></code></td>
						<td><?php echo esc_html( $entry['username'] ); ?></td>
						<td><?php echo esc_html( isset( $all_idps[ $entry['idp_slug'] ] ) ? $all_idps[ $entry['idp_slug'] ]['name'] : $entry['idp_slug'] ); ?></td>
						<td><?php echo esc_html( $entry['ip_address'] ); ?></td>
						<td><?php echo esc_html( $entry['message'] ); ?></td>
					</tr>
				<?php endforeach; ?>
			<?php endif; ?>
		</tbody>
	</table>

	<!-- Pagination -->
	<div class="tablenav bottom">
		<div class="tablenav-pages">
			<span class="oasso-rows-per-page" style="margin-right: 12px;">
				<?php esc_html_e( 'Rows per page:', 'open-access-sso' ); ?>
				<select name="per_page" onchange="
					var url = new URL( window.location.href );
					url.searchParams.set( 'per_page', this.value );
					url.searchParams.delete( 'paged' );
					window.location.href = url.toString();
				">
					<?php foreach ( array( 20, 50, 100 ) as $option ) : ?>
						<option value="<?php echo esc_attr( $option ); ?>" <?php selected( $per_page, $option ); ?>>
							<?php echo esc_html( $option ); ?>
						</option>
					<?php endforeach; ?>
				</select>
			</span>
			<?php
			echo paginate_links( array( // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- paginate_links returns safe HTML.
				'base'      => add_query_arg( 'paged', '%#%', $base_url ),
				'format'    => '',
				'current'   => $current_page,
				'total'     => $total_pages,
				'prev_text' => '&laquo;',
				'next_text' => '&raquo;',
				'add_args'  => array(
					'event_type' => $filter_event,
					'idp_slug'   => $filter_idp,
					'date_from'  => $filter_from,
					'date_to'    => $filter_to,
					'search'     => $filter_search,
					'per_page'   => $per_page,
				),
			) );
			?>
		</div>
	</div>

	<hr>

	<!-- Retention Settings -->
	<div class="oasso-card" style="margin-top: 20px; flex: none;">
		<h3><?php esc_html_e( 'Retention Settings', 'open-access-sso' ); ?></h3>
		<p class="description">
			<?php esc_html_e( 'Control how long audit entries are kept. Old entries are pruned automatically on a daily schedule, or immediately with the "Prune Now" button below.', 'open-access-sso' ); ?>
		</p>
		<form method="post" action="<?php echo esc_url( admin_url( 'admin.php' ) ); ?>">
			<?php wp_nonce_field( 'oasso-save-audit-settings' ); ?>
			<input type="hidden" name="oasso_action" value="save_audit_settings">

			<table class="form-table">
				<tr>
					<th scope="row">
						<label for="audit_retention_days"><?php esc_html_e( 'Retention Period', 'open-access-sso' ); ?></label>
					</th>
					<td>
						<select name="audit_retention_days" id="audit_retention_days">
							<?php
							$options = array(
								30  => __( '30 days', 'open-access-sso' ),
								60  => __( '60 days', 'open-access-sso' ),
								90  => __( '90 days', 'open-access-sso' ),
								180 => __( '180 days', 'open-access-sso' ),
								365 => __( '365 days', 'open-access-sso' ),
								0   => __( 'Unlimited', 'open-access-sso' ),
							);
							foreach ( $options as $val => $label ) :
								?>
								<option value="<?php echo esc_attr( $val ); ?>" <?php selected( $retention_days, $val ); ?>>
									<?php echo esc_html( $label ); ?>
								</option>
							<?php endforeach; ?>
						</select>
						<p class="description">
							<?php esc_html_e( 'Entries older than this are deleted when the log is pruned. Choose "Unlimited" to keep entries until the maximum-entries cap is reached.', 'open-access-sso' ); ?>
						</p>
					</td>
				</tr>
				<tr>
					<th scope="row">
						<label for="audit_max_rows"><?php esc_html_e( 'Maximum Entries', 'open-access-sso' ); ?></label>
					</th>
					<td>
						<input type="number" name="audit_max_rows" id="audit_max_rows"
							value="<?php echo esc_attr( $max_rows ); ?>" min="100" class="small-text">
						<p class="description">
							<?php esc_html_e( 'Hard safety cap, regardless of retention period. When the log grows beyond this many rows, the oldest entries are pruned. Minimum 100.', 'open-access-sso' ); ?>
						</p>
					</td>
				</tr>
			</table>

			<?php submit_button( __( 'Save Settings', 'open-access-sso' ) ); ?>
		</form>

		<!-- Manual Prune -->
		<form method="post" action="<?php echo esc_url( admin_url( 'admin.php' ) ); ?>" style="margin-top: 8px;">
			<?php wp_nonce_field( 'oasso-prune-audit-log' ); ?>
			<input type="hidden" name="oasso_action" value="prune_audit_log">
			<?php submit_button( __( 'Prune Now', 'open-access-sso' ), 'secondary', 'prune', false ); ?>
			<p class="description">
				<?php esc_html_e( 'Applies the retention period and maximum-entries cap immediately. Save your settings first if you changed them.', 'open-access-sso' ); ?>
			</p>
		</form>
	</div>

</div>
