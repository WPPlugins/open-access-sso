<?php
/**
 * Access Control settings view.
 *
 * Global configuration for content restriction behaviour: what happens
 * when a visitor tries to access a restricted page/post.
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

// Form processing handled by class-admin.php via oasso_action router (PRG pattern).

// Load current settings.
$restrict_action          = oasso_get_setting( 'restrict_action', 'message' );
// Migrate legacy values.
if ( in_array( $restrict_action, array( 'login', 'sso' ), true ) ) {
	$restrict_action = 'message';
}
$restrict_url             = oasso_get_setting( 'restrict_url', '' );
$restrict_message         = oasso_get_setting( 'restrict_message', '' );
$require_login_all_pages  = oasso_get_setting( 'require_login_all_pages', false );
$domain_restriction_mode  = oasso_get_setting( 'domain_restriction_mode', 'none' );
$allowed_domains          = oasso_get_setting( 'allowed_domains', '' );
?>

<div class="wrap oasso-access-control">

	<h2><?php esc_html_e( 'Content Access Control', 'open-access-sso' ); ?></h2>

	<p class="description">
		<?php esc_html_e( 'These settings control what happens when a visitor is blocked from a restricted page or post. Choose which pages are restricted using the "Open Access SSO — Restrict" meta box in the post/page editor; this screen only sets the site-wide blocked-access behaviour. Enforcement requires the Access Control module to be enabled on the Dashboard.', 'open-access-sso' ); ?>
	</p>

	<form method="post" action="<?php echo esc_url( admin_url( 'admin.php' ) ); ?>">
		<?php wp_nonce_field( 'oasso-save-access-settings' ); ?>
		<input type="hidden" name="oasso_action" value="save_access_settings" />

		<table class="form-table" role="presentation">

			<tr>
				<th scope="row"><?php esc_html_e( 'Require Login for All Pages', 'open-access-sso' ); ?></th>
				<td>
					<label>
						<input type="checkbox" name="require_login_all_pages" value="1" <?php checked( $require_login_all_pages ); ?> />
						<?php esc_html_e( 'Redirect all unauthenticated frontend visitors to SSO login', 'open-access-sso' ); ?>
					</label>
					<p class="description">
						<?php esc_html_e( 'When enabled, every page on the site requires authentication. This is separate from Force SSO (which replaces the WordPress login page). Bypass URLs configured in Dashboard still apply.', 'open-access-sso' ); ?>
					</p>
				</td>
			</tr>

			<tr>
				<th scope="row">
					<?php esc_html_e( 'Restriction Action', 'open-access-sso' ); ?>
				</th>
				<td>
					<fieldset>
						<legend class="screen-reader-text">
							<span><?php esc_html_e( 'Restriction Action', 'open-access-sso' ); ?></span>
						</legend>

						<label style="display: block; margin-bottom: 8px;">
							<input
								type="radio"
								name="restrict_action"
								value="message"
								<?php checked( $restrict_action, 'message' ); ?>
							/>
							<?php esc_html_e( 'Show a restriction message', 'open-access-sso' ); ?>
						</label>

						<label style="display: block; margin-bottom: 8px;">
							<input
								type="radio"
								name="restrict_action"
								value="redirect"
								<?php checked( $restrict_action, 'redirect' ); ?>
							/>
							<?php esc_html_e( 'Redirect to a custom URL', 'open-access-sso' ); ?>
						</label>
					</fieldset>
					<p class="description">
						<?php esc_html_e( 'What happens when a logged-in user tries to access a page they do not have the required role for. Users who are not logged in are always redirected to SSO login.', 'open-access-sso' ); ?>
					</p>
				</td>
			</tr>

			<tr id="oasso-redirect-url-row" style="<?php echo 'redirect' !== $restrict_action ? 'display: none;' : ''; ?>">
				<th scope="row">
					<label for="oasso_restrict_url">
						<?php esc_html_e( 'Custom Redirect URL', 'open-access-sso' ); ?>
					</label>
				</th>
				<td>
					<input
						type="url"
						id="oasso_restrict_url"
						name="restrict_url"
						value="<?php echo esc_attr( $restrict_url ); ?>"
						class="regular-text"
						placeholder="https://example.com/access-denied"
					/>
					<p class="description">
						<?php esc_html_e( 'Logged-in users who lack the required role are sent to this URL (for example, an "access denied" page). Used only when the action above is set to "Redirect to a custom URL".', 'open-access-sso' ); ?>
					</p>
				</td>
			</tr>

			<tr id="oasso-restrict-message-row" style="<?php echo 'message' !== $restrict_action ? 'display: none;' : ''; ?>">
				<th scope="row">
					<label for="oasso_restrict_message">
						<?php esc_html_e( 'Restriction Message', 'open-access-sso' ); ?>
					</label>
				</th>
				<td>
					<textarea
						id="oasso_restrict_message"
						name="restrict_message"
						rows="5"
						class="large-text"
						placeholder="<?php esc_attr_e( 'You do not have permission to access this content.', 'open-access-sso' ); ?>"
					><?php echo esc_textarea( $restrict_message ); ?></textarea>
					<p class="description">
						<?php esc_html_e( 'Shown in place of the restricted content to logged-in users who lack the required role. The same HTML you can use in a post is allowed (links, bold, italic, paragraphs, and so on). Leave blank to use the default message.', 'open-access-sso' ); ?>
					</p>
				</td>
			</tr>

		</table>

		<h2 style="margin-top: 30px;"><?php esc_html_e( 'Email Domain Restriction', 'open-access-sso' ); ?></h2>

		<p class="description">
			<?php esc_html_e( 'Allow or deny SSO login based on the domain of the email address received from the IdP. The check runs during login, before the WordPress account is created or updated, so users whose email domain is not permitted are turned away.', 'open-access-sso' ); ?>
		</p>

		<table class="form-table" role="presentation">

			<tr>
				<th scope="row">
					<?php esc_html_e( 'Domain Restriction Mode', 'open-access-sso' ); ?>
				</th>
				<td>
					<fieldset>
						<legend class="screen-reader-text">
							<span><?php esc_html_e( 'Domain Restriction Mode', 'open-access-sso' ); ?></span>
						</legend>

						<label style="display: block; margin-bottom: 8px;">
							<input
								type="radio"
								name="domain_restriction_mode"
								value="none"
								<?php checked( $domain_restriction_mode, 'none' ); ?>
							/>
							<?php esc_html_e( 'No restriction (all domains allowed)', 'open-access-sso' ); ?>
						</label>

						<label style="display: block; margin-bottom: 8px;">
							<input
								type="radio"
								name="domain_restriction_mode"
								value="allow"
								<?php checked( $domain_restriction_mode, 'allow' ); ?>
							/>
							<?php esc_html_e( 'Allow listed domains only', 'open-access-sso' ); ?>
						</label>

						<label style="display: block; margin-bottom: 8px;">
							<input
								type="radio"
								name="domain_restriction_mode"
								value="deny"
								<?php checked( $domain_restriction_mode, 'deny' ); ?>
							/>
							<?php esc_html_e( 'Deny listed domains', 'open-access-sso' ); ?>
						</label>
					</fieldset>
				</td>
			</tr>

			<tr id="oasso-domains-row" style="<?php echo 'none' === $domain_restriction_mode ? 'display: none;' : ''; ?>">
				<th scope="row">
					<label for="oasso_allowed_domains">
						<?php esc_html_e( 'Email Domains', 'open-access-sso' ); ?>
					</label>
				</th>
				<td>
					<textarea
						id="oasso_allowed_domains"
						name="allowed_domains"
						rows="3"
						class="large-text"
						placeholder="company.com, partner.org"
					><?php echo esc_textarea( $allowed_domains ); ?></textarea>
					<p class="description">
						<?php esc_html_e( 'Comma-separated list of email domains, without the "@" (for example: company.com, partner.org). In allow mode only these domains may sign in; in deny mode these domains are blocked.', 'open-access-sso' ); ?>
					</p>
				</td>
			</tr>

		</table>

		<?php submit_button( __( 'Save Settings', 'open-access-sso' ) ); ?>

	</form>

	<div class="card" style="max-width: 720px; margin-top: 20px;">
		<h3><?php esc_html_e( 'How Per-Page Restrictions Work', 'open-access-sso' ); ?></h3>
		<p>
			<?php esc_html_e( 'To restrict a specific page, post, or custom post type:', 'open-access-sso' ); ?>
		</p>
		<ol>
			<li><?php esc_html_e( 'Edit the page or post in the WordPress editor.', 'open-access-sso' ); ?></li>
			<li><?php esc_html_e( 'Find the "Open Access SSO — Restrict" meta box in the sidebar.', 'open-access-sso' ); ?></li>
			<li><?php esc_html_e( 'Check the roles that should be allowed to view the content.', 'open-access-sso' ); ?></li>
			<li><?php esc_html_e( 'Optionally check "Logged in via SSO only" to require SAML authentication.', 'open-access-sso' ); ?></li>
			<li><?php esc_html_e( 'Save or update the page.', 'open-access-sso' ); ?></li>
		</ol>
		<p>
			<?php esc_html_e( 'Visitors who do not meet the restriction criteria will be handled according to the "Restriction Action" setting configured above. Administrators always have access to all content.', 'open-access-sso' ); ?>
		</p>
	</div>

</div>

<?php ob_start(); ?>
(function() {
	var radios     = document.querySelectorAll('input[name="restrict_action"]');
	var urlRow     = document.getElementById('oasso-redirect-url-row');
	var messageRow = document.getElementById('oasso-restrict-message-row');

	function toggleRows() {
		var selected = document.querySelector('input[name="restrict_action"]:checked');
		if ( ! selected ) return;

		urlRow.style.display     = ( selected.value === 'redirect' ) ? '' : 'none';
		messageRow.style.display = ( selected.value === 'message' )  ? '' : 'none';
	}

	for ( var i = 0; i < radios.length; i++ ) {
		radios[i].addEventListener('change', toggleRows);
	}

	// Domain restriction mode toggle.
	var domainRadios = document.querySelectorAll('input[name="domain_restriction_mode"]');
	var domainsRow   = document.getElementById('oasso-domains-row');

	function toggleDomainsRow() {
		var selected = document.querySelector('input[name="domain_restriction_mode"]:checked');
		if ( ! selected ) return;

		domainsRow.style.display = ( selected.value === 'none' ) ? 'none' : '';
	}

	for ( var j = 0; j < domainRadios.length; j++ ) {
		domainRadios[j].addEventListener('change', toggleDomainsRow);
	}
})();
<?php wp_add_inline_script( 'oasso-admin', ob_get_clean(), 'before' ); ?>

<?php if ( oasso_is_module_enabled( 'media_restriction' ) ) : ?>

<div class="oasso-card" style="margin-top: 20px; max-width: 720px;">

	<h2><?php esc_html_e( 'Media / File Restriction', 'open-access-sso' ); ?></h2>

	<p class="description">
		<?php esc_html_e( 'Files placed in the protected uploads directory are served through an authenticated proxy instead of being downloadable by direct URL. Use the roles below to decide who may retrieve them.', 'open-access-sso' ); ?>
	</p>

	<form method="post" action="<?php echo esc_url( admin_url( 'admin.php' ) ); ?>">
		<?php wp_nonce_field( 'oasso-save-media-settings' ); ?>
		<input type="hidden" name="oasso_action" value="save_media_settings" />

		<table class="form-table" role="presentation">

			<tr>
				<th scope="row"><?php esc_html_e( 'Allowed Roles (Protected Directory)', 'open-access-sso' ); ?></th>
				<td>
					<?php
					$saved_dir_roles = oasso_get_setting( 'media_protected_dir_roles', array() );
					if ( ! is_array( $saved_dir_roles ) ) {
						$saved_dir_roles = array();
					}
					$all_roles = wp_roles()->get_names();
					?>
					<?php foreach ( $all_roles as $role_slug => $role_name ) : ?>
						<label style="display: block; margin-bottom: 4px;">
							<input
								type="checkbox"
								name="media_protected_dir_roles[]"
								value="<?php echo esc_attr( $role_slug ); ?>"
								<?php checked( in_array( $role_slug, $saved_dir_roles, true ) ); ?>
							/>
							<?php echo esc_html( translate_user_role( $role_name ) ); ?>
						</label>
					<?php endforeach; ?>
					<p class="description">
						<?php esc_html_e( 'Only users with one of the selected roles may access files from the protected directory. Leave all unchecked to allow any logged-in user.', 'open-access-sso' ); ?>
					</p>
				</td>
			</tr>

			<tr>
				<th scope="row"><?php esc_html_e( 'Require SSO', 'open-access-sso' ); ?></th>
				<td>
					<?php $require_sso = (bool) oasso_get_setting( 'media_protected_dir_require_sso', false ); ?>
					<label>
						<input
							type="checkbox"
							name="media_protected_dir_require_sso"
							value="1"
							<?php checked( $require_sso, true ); ?>
						/>
						<?php esc_html_e( 'Require SSO authentication to access protected files', 'open-access-sso' ); ?>
					</label>
					<p class="description">
						<?php esc_html_e( 'When enabled, only users who logged in through the SAML identity provider may download protected files. Other logged-in WordPress users are denied. Off by default.', 'open-access-sso' ); ?>
					</p>
				</td>
			</tr>

			<tr>
				<th scope="row"><?php esc_html_e( 'Protected Directory', 'open-access-sso' ); ?></th>
				<td>
					<?php
					$upload_dir    = wp_upload_dir();
					$protected_dir = trailingslashit( $upload_dir['basedir'] ) . 'oasso-protected';
					?>
					<code><?php echo esc_html( $protected_dir ); ?></code>
					<p class="description">
						<?php esc_html_e( 'Place files you want to restrict in this directory. They will be served through the Open Access SSO file proxy instead of being directly accessible.', 'open-access-sso' ); ?>
					</p>
				</td>
			</tr>

		</table>

		<?php submit_button( __( 'Save Media Settings', 'open-access-sso' ) ); ?>

	</form>

</div>

<?php endif; ?>
