<?php
/**
 * Import / Export configuration view.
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
?>

<div class="oasso-import-export">

	<h2><?php esc_html_e( 'Import / Export Configuration', 'open-access-sso' ); ?></h2>
	<p class="description">
		<?php esc_html_e( 'Export your Open Access SSO configuration to move it between WordPress sites, or import a previously exported configuration file.', 'open-access-sso' ); ?>
	</p>

	<div class="notice notice-info inline">
		<p>
			<?php esc_html_e( 'Exports include global plugin settings, Identity Providers, attribute maps, role rules, access control settings, WooCommerce mappings, and Service Provider settings.', 'open-access-sso' ); ?>
		</p>
		<p>
			<?php esc_html_e( 'Secret values such as private keys and bypass secrets are excluded by default. You must opt in explicitly if you want them included in the export file.', 'open-access-sso' ); ?>
		</p>
	</div>

	<div style="display:grid; grid-template-columns: minmax(320px, 1fr) minmax(320px, 1fr); gap: 24px; align-items:start; margin-top: 20px;">
		<div class="postbox" style="padding: 20px;">
			<h3 style="margin-top: 0;"><?php esc_html_e( 'Export', 'open-access-sso' ); ?></h3>
			<form method="post" action="<?php echo esc_url( admin_url( 'admin.php' ) ); ?>">
				<?php wp_nonce_field( 'oasso-export-config' ); ?>
				<input type="hidden" name="oasso_action" value="export_config" />

				<p>
					<label>
						<input type="checkbox" name="include_secrets" value="1" />
						<?php esc_html_e( 'Include secrets such as private keys and bypass secret values', 'open-access-sso' ); ?>
					</label>
				</p>
				<p class="description">
					<?php esc_html_e( 'Leave this unchecked for safer migration files. Secret values can be re-entered manually on the destination site.', 'open-access-sso' ); ?>
				</p>

				<?php submit_button( __( 'Download Configuration Export', 'open-access-sso' ), 'primary', 'submit', false ); ?>
			</form>
		</div>

		<div class="postbox" style="padding: 20px;">
			<h3 style="margin-top: 0;"><?php esc_html_e( 'Import', 'open-access-sso' ); ?></h3>
			<form method="post" action="<?php echo esc_url( admin_url( 'admin.php' ) ); ?>" enctype="multipart/form-data">
				<?php wp_nonce_field( 'oasso-import-config' ); ?>
				<input type="hidden" name="oasso_action" value="import_config" />

				<p>
					<label for="config_file"><strong><?php esc_html_e( 'Configuration File', 'open-access-sso' ); ?></strong></label><br>
					<input type="file" id="config_file" name="config_file" accept=".json,application/json" />
				</p>

				<p>
					<label>
						<input type="checkbox" name="replace_existing_config" value="1" />
						<?php esc_html_e( 'Replace the current Open Access SSO configuration on this site', 'open-access-sso' ); ?>
					</label>
				</p>
				<p class="description">
					<?php esc_html_e( 'When the import file does not include secret settings, the current secret values on this site are preserved automatically.', 'open-access-sso' ); ?>
				</p>

				<?php submit_button( __( 'Import Configuration', 'open-access-sso' ), 'secondary', 'submit', false ); ?>
			</form>
		</div>
	</div>

</div>
