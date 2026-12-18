<?php
/**
 * Dashboard view — plugin status overview and module toggles.
 *
 * @package OpenAccessSSO
 * @since   1.0.0
 *
 * @var array $idp_list Associative array of [ slug => config ] for all IdPs.
 */

// Prevent direct access.
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound -- View partials are include()d inside Admin render methods; their variables are method-scoped locals, not globals.

if ( ! current_user_can( 'manage_options' ) ) {
	return;
}

$idp_count       = count( $idp_list );
$enabled_modules = oasso_get_setting( 'enabled_modules', array() );
$force_sso       = oasso_get_setting( 'force_sso', false );
?>

<div class="oasso-dashboard">

	<div class="oasso-dashboard-cards">

		<!-- IdP count -->
		<div class="oasso-card">
			<h3><?php esc_html_e( 'Identity Providers', 'open-access-sso' ); ?></h3>
			<p class="oasso-card-number"><?php echo esc_html( $idp_count ); ?></p>
			<p class="oasso-card-label">
				<?php
				echo esc_html(
					sprintf(
					/* translators: %d: number of configured identity providers */
						_n( '%d IdP configured', '%d IdPs configured', $idp_count, 'open-access-sso' ),
						$idp_count
					)
				);
				?>
			</p>
			<a href="<?php echo esc_url( admin_url( 'admin.php?page=open-access-sso&tab=idp' ) ); ?>" class="button">
				<?php esc_html_e( 'Manage IdPs', 'open-access-sso' ); ?>
			</a>
		</div>

		<!-- SSO Status -->
		<div class="oasso-card">
			<h3><?php esc_html_e( 'SSO Status', 'open-access-sso' ); ?></h3>
			<?php if ( $force_sso ) : ?>
				<span class="oasso-badge oasso-badge-enabled"><?php esc_html_e( 'Force SSO Enabled', 'open-access-sso' ); ?></span>
			<?php else : ?>
				<span class="oasso-badge oasso-badge-disabled"><?php esc_html_e( 'Force SSO Disabled', 'open-access-sso' ); ?></span>
			<?php endif; ?>
			<?php if ( defined( 'OASSO_BYPASS' ) && OASSO_BYPASS ) : ?>
				<p class="oasso-notice-inline">
					<?php esc_html_e( 'Emergency bypass is active (OASSO_BYPASS constant). Force SSO is bypassed but the plugin remains fully functional.', 'open-access-sso' ); ?>
				</p>
			<?php endif; ?>
			<?php if ( oasso_get_setting( 'sign_authn_requests', false ) ) : ?>
				<span class="oasso-badge oasso-badge-enabled" style="margin-top: 4px;"><?php esc_html_e( 'Request Signing Enabled', 'open-access-sso' ); ?></span>
			<?php endif; ?>
			<?php if ( oasso_get_setting( 'debug_mode', false ) ) : ?>
				<span class="oasso-badge oasso-badge-disabled" style="margin-top: 4px;"><?php esc_html_e( 'Debug Logging Active', 'open-access-sso' ); ?></span>
			<?php endif; ?>
		</div>

		<!-- Enabled Modules -->
		<div class="oasso-card">
			<h3><?php esc_html_e( 'Enabled Modules', 'open-access-sso' ); ?></h3>
			<?php
			$module_labels = array(
				'core'              => __( 'Core SSO', 'open-access-sso' ),
				'role_mapping'      => __( 'Role Mapping', 'open-access-sso' ),
				'page_restriction'  => __( 'Access Control', 'open-access-sso' ),
				'audit_log'         => __( 'Audit Log', 'open-access-sso' ),
				'block_visibility'  => __( 'Block Visibility', 'open-access-sso' ),
				'media_restriction' => __( 'Media / File Restriction', 'open-access-sso' ),
				'woocommerce'       => __( 'WooCommerce Integration', 'open-access-sso' ),
			);
			$active_modules = array();
			foreach ( $module_labels as $slug => $label ) {
				if ( in_array( $slug, $enabled_modules, true ) ) {
					$active_modules[ $slug ] = $label;
				}
			}
			?>
			<?php if ( ! empty( $active_modules ) ) : ?>
				<ul class="oasso-module-list">
					<?php foreach ( $active_modules as $mod_label ) : ?>
						<li><?php echo esc_html( $mod_label ); ?></li>
					<?php endforeach; ?>
				</ul>
			<?php else : ?>
				<p><?php esc_html_e( 'No modules enabled.', 'open-access-sso' ); ?></p>
			<?php endif; ?>
		</div>

	</div>

	<!-- Module Toggles -->
	<div class="oasso-card" id="oasso-modules" style="margin-top: 20px; flex: none;">
		<h3><?php esc_html_e( 'Enabled Modules', 'open-access-sso' ); ?></h3>
		<p class="description">
			<?php esc_html_e( 'Turn features on or off. Each enabled module adds its own tab and settings. Core SSO is always active and cannot be disabled. WooCommerce Integration only takes effect when WooCommerce is installed and active.', 'open-access-sso' ); ?>
		</p>
		<form method="post" action="<?php echo esc_url( admin_url( 'admin.php' ) ); ?>">
			<?php wp_nonce_field( 'oasso-save-settings' ); ?>
			<input type="hidden" name="oasso_action" value="save_settings" />
			<input type="hidden" name="oasso_form" value="modules" />

			<table class="form-table" role="presentation">
				<tr>
					<th scope="row"><?php esc_html_e( 'Modules', 'open-access-sso' ); ?></th>
					<td>
						<?php
						$all_modules = array(
							'core'             => __( 'Core SSO (includes Attribute Mapping & Redirect Rules)', 'open-access-sso' ),
							'role_mapping'     => __( 'Role Mapping', 'open-access-sso' ),
							'page_restriction' => __( 'Access Control', 'open-access-sso' ),
							'woocommerce'      => __( 'WooCommerce Integration', 'open-access-sso' ),
							'audit_log'        => __( 'Audit Log', 'open-access-sso' ),
							'block_visibility'  => __( 'Block Visibility (Gutenberg)', 'open-access-sso' ),
							'media_restriction' => __( 'Media / File Restriction', 'open-access-sso' ),
						);
						foreach ( $all_modules as $mod_slug => $mod_label ) :
							$is_core = ( 'core' === $mod_slug );
							?>
							<label style="display: block; margin-bottom: 4px;">
								<input type="checkbox" name="enabled_modules[]"
									value="<?php echo esc_attr( $mod_slug ); ?>"
									<?php checked( in_array( $mod_slug, $enabled_modules, true ) ); ?>
									<?php disabled( $is_core ); ?> />
								<?php echo esc_html( $mod_label ); ?>
								<?php if ( $is_core ) : ?>
									<input type="hidden" name="enabled_modules[]" value="core" />
								<?php endif; ?>
							</label>
						<?php endforeach; ?>
					</td>
				</tr>
			</table>

			<?php submit_button( __( 'Save Modules', 'open-access-sso' ) ); ?>
		</form>
	</div>

	<!-- General Settings -->
	<div class="oasso-card" style="margin-top: 20px; flex: none;">
		<h3><?php esc_html_e( 'General Settings', 'open-access-sso' ); ?></h3>
		<p class="description">
			<?php esc_html_e( 'Site-wide login behaviour and account-handling defaults. The defaults are chosen to be safe; only relax them for IdPs you fully trust.', 'open-access-sso' ); ?>
		</p>
		<form method="post" action="<?php echo esc_url( admin_url( 'admin.php' ) ); ?>">
			<?php wp_nonce_field( 'oasso-save-settings' ); ?>
			<input type="hidden" name="oasso_action" value="save_settings" />
			<input type="hidden" name="oasso_form" value="general" />

			<table class="form-table" role="presentation">
				<tr>
					<th scope="row"><?php esc_html_e( 'Force SSO', 'open-access-sso' ); ?></th>
					<td>
						<label>
							<input type="checkbox" name="force_sso" value="1" <?php checked( oasso_get_setting( 'force_sso', false ) ); ?> />
							<?php esc_html_e( 'Redirect all unauthenticated visitors to the IdP for login', 'open-access-sso' ); ?>
						</label>
						<p class="description">
							<?php esc_html_e( 'Off by default. When on, every front-end and wp-login.php request from a logged-out visitor is sent to the IdP. Configure at least one enabled IdP first, and set up an emergency bypass before enabling so a misconfiguration cannot lock you out.', 'open-access-sso' ); ?>
						</p>
						<p class="description">
							<?php esc_html_e( 'Two bypass paths: (1) add define(\'OASSO_BYPASS\', true); to wp-config.php to disable Force SSO entirely, or (2) set a Bypass Secret Key below and visit your site with ?oasso_bypass_key=YOUR_KEY to bypass for the current browser session.', 'open-access-sso' ); ?>
						</p>
						<p class="description">
							<?php esc_html_e( 'While Force SSO is on, native username/password sign-in is rejected (admins included — recover with the bypass key above or define(\'OASSO_BYPASS\', true); in wp-config.php), and XML-RPC and Application Passwords are disabled unless re-enabled below.', 'open-access-sso' ); ?>
						</p>
					</td>
				</tr>
				<tr>
					<th scope="row"><?php esc_html_e( 'Allow Application Passwords', 'open-access-sso' ); ?></th>
					<td>
						<label>
							<input type="checkbox" name="force_sso_allow_app_passwords" value="1" <?php checked( oasso_get_setting( 'force_sso_allow_app_passwords', false ) ); ?> />
							<?php esc_html_e( 'Keep Application Passwords working while Force SSO is on', 'open-access-sso' ); ?>
						</label>
						<p class="description">
							<?php esc_html_e( 'Off by default. Only takes effect when Force SSO is enabled. Application Passwords are per-application tokens for API/mobile integrations that bypass the IdP and any MFA, so enable this only for integrations you trust, and revoke unused passwords (e.g. when offboarding a user).', 'open-access-sso' ); ?>
						</p>
					</td>
				</tr>
				<tr>
					<th scope="row"><?php esc_html_e( 'Allow XML-RPC', 'open-access-sso' ); ?></th>
					<td>
						<label>
							<input type="checkbox" name="force_sso_allow_xmlrpc" value="1" <?php checked( oasso_get_setting( 'force_sso_allow_xmlrpc', false ) ); ?> />
							<?php esc_html_e( 'Keep XML-RPC working while Force SSO is on', 'open-access-sso' ); ?>
						</label>
						<p class="description">
							<?php esc_html_e( 'Off by default. Only takes effect when Force SSO is enabled. Re-enabling restores XML-RPC, including username/password (basic) authentication — the classic brute-force surface. Leave off unless a legacy integration requires XML-RPC.', 'open-access-sso' ); ?>
						</p>
					</td>
				</tr>
				<tr>
					<th scope="row">
						<label for="bypass_secret_key"><?php esc_html_e( 'Bypass Secret Key', 'open-access-sso' ); ?></label>
					</th>
					<td>
						<?php
						// The stored value is read ONLY to decide which state to
						// draw — never to display. It is a one-way hash, and a
						// value the UI renders is a value that leaks to
						// screenshots, screen-shares and proxy logs.
						$bypass_configured = ( '' !== (string) oasso_get_setting( 'bypass_secret_key', '' ) );

						// Show-once reveal: single-read, deleted the moment it
						// is rendered, so a refresh cannot show the key twice.
						$bypass_reveal_key = 'oasso_bypass_reveal_' . get_current_user_id();
						$bypass_reveal     = get_transient( $bypass_reveal_key );
						if ( false !== $bypass_reveal ) {
							delete_transient( $bypass_reveal_key );
						}
						?>

						<?php if ( false !== $bypass_reveal ) : ?>
							<div class="notice notice-warning inline oasso-bypass-reveal">
								<p><strong><?php esc_html_e( 'Record this key now — it will not be shown again.', 'open-access-sso' ); ?></strong></p>
								<p><code class="oasso-bypass-reveal-value"><?php echo esc_html( $bypass_reveal ); ?></code></p>
								<p class="description"><?php esc_html_e( 'The key is stored as a one-way hash, so this plugin cannot show it to you later. If you lose it, generate a new one.', 'open-access-sso' ); ?></p>
							</div>
						<?php endif; ?>

						<?php if ( $bypass_configured ) : ?>
							<p class="oasso-bypass-status">
								<strong><?php esc_html_e( 'Configured', 'open-access-sso' ); ?></strong>
							</p>
							<p>
								<button type="button" class="button" id="oasso-bypass-replace"><?php esc_html_e( 'Replace', 'open-access-sso' ); ?></button>
								<button type="submit" class="button" name="oasso_bypass_remove" value="1"><?php esc_html_e( 'Remove', 'open-access-sso' ); ?></button>
							</p>
							<div id="oasso-bypass-entry" style="display:none;">
								<input type="password" id="bypass_secret_key" name="bypass_secret_key" value="" autocomplete="new-password" class="regular-text" />
								<button type="submit" class="button" name="oasso_bypass_generate" value="1"><?php esc_html_e( 'Generate', 'open-access-sso' ); ?></button>
							</div>
						<?php else : ?>
							<input type="password" id="bypass_secret_key" name="bypass_secret_key" value="" autocomplete="new-password" class="regular-text" />
							<button type="submit" class="button" name="oasso_bypass_generate" value="1"><?php esc_html_e( 'Generate', 'open-access-sso' ); ?></button>
						<?php endif; ?>

						<p class="description">
							<?php esc_html_e( 'Optional. A key for URL-based emergency bypass: visit your site with ?oasso_bypass_key=YOUR_KEY to bypass Force SSO for the current browser session without editing wp-config.php. Must be at least 24 characters; use a long, random value, as this key short-circuits SSO. The key is stored as a one-way hash and is shown only once, when you set it — record it somewhere safe. Leave blank to disable URL-based bypass.', 'open-access-sso' ); ?>
						</p>
					</td>
				</tr>
				<tr>
					<th scope="row">
						<label for="clock_skew"><?php esc_html_e( 'Clock Skew Tolerance', 'open-access-sso' ); ?></label>
					</th>
					<td>
						<input type="number" id="clock_skew" name="clock_skew" value="<?php echo esc_attr( oasso_get_clock_skew() ); ?>" min="0" max="600" class="small-text" />
						<?php esc_html_e( 'seconds', 'open-access-sso' ); ?>
						<p class="description">
							<?php esc_html_e( 'Allowed difference between this site\'s clock and the IdP\'s when validating assertion timestamps (NotBefore / NotOnOrAfter). Range 0-600 seconds; default 120. Increase only if legitimate logins fail with timestamp errors.', 'open-access-sso' ); ?>
						</p>
					</td>
				</tr>
				<tr>
					<th scope="row"><?php esc_html_e( 'Auto-Create Users', 'open-access-sso' ); ?></th>
					<td>
						<label>
							<input type="checkbox" name="auto_create_users" value="1" <?php checked( oasso_get_setting( 'auto_create_users', true ) ); ?> />
							<?php esc_html_e( 'Automatically create a WordPress account for first-time SSO users', 'open-access-sso' ); ?>
						</label>
						<p class="description">
							<?php esc_html_e( 'On by default. When off, only people who already have a matching WordPress account can log in via SSO; everyone else is rejected.', 'open-access-sso' ); ?>
						</p>
					</td>
				</tr>
				<tr>
					<th scope="row"><?php esc_html_e( 'Link Existing Users by Email', 'open-access-sso' ); ?></th>
					<td>
						<label>
							<input type="checkbox" name="link_existing_by_email" value="1" <?php checked( oasso_get_setting( 'link_existing_by_email', false ) ); ?> />
							<?php esc_html_e( 'On first SSO, link to an existing WordPress account if the email matches', 'open-access-sso' ); ?>
						</label>
						<p class="description">
							<?php esc_html_e( 'Disabled by default. When enabled, first-time SSO users are matched to existing accounts by email. Never links administrators or accounts already tied to a different IdP. Leave off unless your IdP is fully trusted.', 'open-access-sso' ); ?>
						</p>
					</td>
				</tr>
				<tr>
					<th scope="row"><?php esc_html_e( 'Allow IdP to Update User Email', 'open-access-sso' ); ?></th>
					<td>
						<label>
							<input type="checkbox" name="allow_email_overwrite" value="1" <?php checked( oasso_get_setting( 'allow_email_overwrite', false ) ); ?> />
							<?php esc_html_e( 'Let subsequent SSO logins change the user_email attribute', 'open-access-sso' ); ?>
						</label>
						<p class="description">
							<?php esc_html_e( 'Disabled by default. When disabled, the email captured at account creation is locked. A compromised IdP cannot move an existing user to an attacker-controlled email.', 'open-access-sso' ); ?>
						</p>
					</td>
				</tr>
				<tr>
					<th scope="row"><?php esc_html_e( 'Allow Administrator-Level Roles via SSO', 'open-access-sso' ); ?></th>
					<td>
						<label>
							<input type="checkbox" name="allow_privileged_roles" value="1" <?php checked( oasso_get_setting( 'allow_privileged_roles', false ) ); ?> />
							<?php esc_html_e( 'Let role-mapping rules assign administrator-level roles', 'open-access-sso' ); ?>
						</label>
						<p class="description">
							<?php esc_html_e( 'Disabled by default. When disabled, SSO will not grant any role that carries administrator-level capabilities (manage_options, edit_users, etc.); such users receive the default role instead. Enable only if you deliberately map an IdP identity or group to an administrator-level role, and your IdP is fully trusted.', 'open-access-sso' ); ?>
						</p>
					</td>
				</tr>
				<tr>
					<th scope="row"><?php esc_html_e( 'Hide Admin Bar for Subscribers', 'open-access-sso' ); ?></th>
					<td>
						<label>
							<input type="checkbox" name="hide_admin_bar_subscribers" value="1" <?php checked( oasso_get_setting( 'hide_admin_bar_subscribers', false ) ); ?> />
							<?php esc_html_e( 'Hide the front-end admin toolbar for users whose only role is Subscriber', 'open-access-sso' ); ?>
						</label>
						<p class="description">
							<?php esc_html_e( 'Off by default. Affects only the toolbar shown on the front end; it does not change any capabilities.', 'open-access-sso' ); ?>
						</p>
					</td>
				</tr>
				<tr>
					<th scope="row"><?php esc_html_e( 'Remember SSO Logins', 'open-access-sso' ); ?></th>
					<td>
						<label>
							<input type="checkbox" name="sso_remember_me" value="1" <?php checked( oasso_get_setting( 'sso_remember_me', false ) ); ?> />
							<?php esc_html_e( 'Keep SSO users logged in for 14 days (otherwise 2 days)', 'open-access-sso' ); ?>
						</label>
						<p class="description">
							<?php esc_html_e( 'Disabled by default. When enabled, the WordPress auth cookie issued after a successful SSO login uses the longer "Remember Me" lifetime. Match this to your IdP\'s session policy — long sessions are convenient but increase the window of exposure if a session cookie is stolen.', 'open-access-sso' ); ?>
						</p>
					</td>
				</tr>
				<tr>
					<th scope="row"><?php esc_html_e( 'Enable Debug Logging', 'open-access-sso' ); ?></th>
					<td>
						<label>
							<input type="checkbox" name="debug_mode" value="1" <?php checked( oasso_get_setting( 'debug_mode', false ) ); ?> />
							<?php esc_html_e( 'Record SAML request/response events for troubleshooting', 'open-access-sso' ); ?>
						</label>
						<p class="description">
							<?php esc_html_e( 'Off by default. Logs can contain user identifiers and SAML attribute values, so turn this off again once you have finished diagnosing an issue.', 'open-access-sso' ); ?>
						</p>
					</td>
				</tr>
			</table>

			<?php submit_button( __( 'Save Settings', 'open-access-sso' ) ); ?>
		</form>
	</div>

</div>
