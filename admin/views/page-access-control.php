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
$require_login_rest       = oasso_get_setting( 'require_login_rest', false );
// Re-sanitised on the way out, as the gate does: the stored value may have been imported.
$rest_allowlist           = \OpenAccessSSO\Page_Restrictor::sanitize_rest_allowlist( oasso_get_setting( 'rest_allowlist', array() ) );
$domain_restriction_mode  = oasso_get_setting( 'domain_restriction_mode', 'none' );
$allowed_domains          = oasso_get_setting( 'allowed_domains', '' );
?>

<div class="wrap oasso-access-control">

	<h2><?php esc_html_e( 'Content Access Control', 'open-access-sso' ); ?></h2>

	<p class="description">
		<?php esc_html_e( 'These settings control what happens when a visitor is blocked from a restricted page or post. Choose which pages are restricted using the "Open Access SSO — Restrict" meta box in the post/page editor; this screen only sets the site-wide blocked-access behaviour. Enforcement requires the Access Control module to be enabled on the Dashboard.', 'open-access-sso' ); ?>
	</p>

	<?php
	oasso_render_module_disabled_notice(
		'page_restriction',
		__( 'Per-page restrictions, "Require Login for All Pages" and the blocked-access settings below are saved but not enforced. Email Domain Restriction is separate and still applies.', 'open-access-sso' )
	);
	?>

	<?php if ( oasso_is_module_enabled( 'page_restriction' ) && $require_login_all_pages && ! $require_login_rest ) : ?>
		<?php // "inline" keeps the notice here, next to the setting it is about. ?>
		<div class="notice notice-warning inline oasso-rest-open-notice">
			<p>
				<strong><?php esc_html_e( 'The REST API is still open to visitors who are not signed in.', 'open-access-sso' ); ?></strong>
				<?php esc_html_e( '"Require Login for All Pages" covers page views only. Pages, posts and the media list remain readable under /wp-json/ unless they are restricted individually. To close it, tick "Require login for the REST API" below.', 'open-access-sso' ); ?>
			</p>
		</div>
	<?php endif; ?>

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
						<?php esc_html_e( 'When enabled, every page on the site requires authentication. This is separate from Force SSO (which replaces the WordPress login page). The emergency bypass still applies.', 'open-access-sso' ); ?>
					</p>
				</td>
			</tr>

			<tr>
				<th scope="row"><?php esc_html_e( 'REST API', 'open-access-sso' ); ?></th>
				<td>
					<label>
						<input type="checkbox" name="require_login_rest" value="1" <?php checked( $require_login_rest ); ?> />
						<?php esc_html_e( 'Require login for the REST API', 'open-access-sso' ); ?>
					</label>
					<p class="description">
						<?php esc_html_e( 'Takes effect only while "Require Login for All Pages" is on. Requests to /wp-json/ from visitors who are not signed in are refused (HTTP 401), except the routes listed below. Signed-in users, including the block editor, are not affected. Check first that nothing on your site needs the REST API without sign-in: some forms, shop and newsletter plugins do.', 'open-access-sso' ); ?>
					</p>
					<p style="margin-top: 12px;">
						<label for="oasso-rest-allowlist"><strong><?php esc_html_e( 'REST routes that stay open', 'open-access-sso' ); ?></strong></label>
					</p>
					<textarea id="oasso-rest-allowlist" name="rest_allowlist" rows="4" class="large-text code"><?php echo esc_textarea( implode( "\n", $rest_allowlist ) ); ?></textarea>
					<p class="description">
						<?php esc_html_e( 'One per line: a namespace such as contact-form-7, or a route such as wp/v2/posts. An entry opens that route and everything beneath it.', 'open-access-sso' ); ?>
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
				<td colspan="2">
					<?php
					$oasso_relocated_ids = \OpenAccessSSO\Media_Relocator::query_relocated_ids();
					$oasso_counts        = get_transient( 'oasso_media_counts' );
					if ( ! is_array( $oasso_counts ) ) {
						// Orphan-dir count needs every currently-live token so the
						// health check can tell "abandoned partial copy" (no
						// attachment references it) from "in-use token dir".
						$oasso_known_tokens = array_values( array_filter( array_map(
							static fn( int $id ): string => \OpenAccessSSO\Media_Relocator::get_token( $id ),
							$oasso_relocated_ids
						) ) );
						$oasso_counts = array(
							'pending'     => count( \OpenAccessSSO\Media_Relocator::query_pending_ids() ),
							'relocated'   => count( $oasso_relocated_ids ),
							'unprotected' => count( \OpenAccessSSO\Media_Relocator::find_relocated_unprotected( $oasso_relocated_ids ) ),
							'residue'     => count( \OpenAccessSSO\Media_Relocator::find_source_residue( $oasso_relocated_ids ) ),
							'orphans'     => count( \OpenAccessSSO\Media_Relocator::find_orphan_token_dirs( $oasso_known_tokens ) ),
						);
						set_transient( 'oasso_media_counts', $oasso_counts, 5 * MINUTE_IN_SECONDS );
					}
					global $is_apache, $is_nginx;
					?>
					<h4><?php esc_html_e( 'Protected file relocation', 'open-access-sso' ); ?></h4>
					<p>
						<?php
						if ( $is_apache ) {
							esc_html_e( 'Web server: Apache — the private directory is additionally shielded by .htaccess.', 'open-access-sso' );
						} elseif ( $is_nginx ) {
							esc_html_e( 'Web server: nginx — .htaccess rules do not apply here. Protection relies on the private relocation path and the file gateway (active). Files placed manually in the protected directory are NOT shielded from direct URL access on this server.', 'open-access-sso' );
						} else {
							esc_html_e( 'Web server: unknown — protection relies on the private relocation path and the file gateway (active).', 'open-access-sso' );
						}
						?>
					</p>
					<label>
						<input type="checkbox" name="media_relocate_files" value="1" <?php checked( (bool) oasso_get_setting( 'media_relocate_files', true ) ); ?> />
						<?php esc_html_e( 'Physically relocate protected files out of the public uploads path (recommended)', 'open-access-sso' ); ?>
					</label>
					<?php if ( ! (bool) oasso_get_setting( 'media_relocate_files', true ) ) : ?>
						<p class="description" style="color:#b32d2e;"><strong><?php esc_html_e( 'Warning: with relocation off, protection for non-relocated files is URL-rewriting only — anyone who knows a direct uploads URL can fetch the file bytes.', 'open-access-sso' ); ?></strong></p>
					<?php endif; ?>
					<p>
						<?php
						printf(
							/* translators: 1: relocated count, 2: pending count */
							esc_html__( 'Relocated: %1$d. Still at public URLs (pending): %2$d.', 'open-access-sso' ),
							(int) $oasso_counts['relocated'],
							(int) $oasso_counts['pending']
						);
						?>
					</p>
					<?php
					// With the kill switch off, relocate() preconditions refuse
					// every file — the button could only produce failed batches,
					// and the red warning above already explains the state. The
					// restore buttons stay visible regardless: exiting relocation
					// must always be possible.
					?>
					<?php if ( $oasso_counts['pending'] > 0 && (bool) oasso_get_setting( 'media_relocate_files', true ) ) : ?>
						<button type="button" class="button button-primary" id="oasso-media-relocate-pending" data-nonce="<?php echo esc_attr( wp_create_nonce( 'oasso-media-batch' ) ); ?>">
							<?php printf( /* translators: %d: pending count */ esc_html__( 'Relocate existing protected media (%d)', 'open-access-sso' ), (int) $oasso_counts['pending'] ); ?>
						</button>
					<?php endif; ?>
					<?php if ( $oasso_counts['relocated'] > 0 ) : ?>
						<button type="button" class="button" id="oasso-media-restore-all" data-nonce="<?php echo esc_attr( wp_create_nonce( 'oasso-media-batch' ) ); ?>">
							<?php esc_html_e( 'Restore all relocated media', 'open-access-sso' ); ?>
						</button>
					<?php endif; ?>
					<div id="oasso-media-batch-progress" hidden><progress max="100" value="0"></progress> <span class="oasso-batch-status"></span></div>
					<?php if ( $oasso_counts['unprotected'] > 0 || $oasso_counts['residue'] > 0 || $oasso_counts['orphans'] > 0 ) : ?>
						<p style="color:#b32d2e;">
							<?php
							printf(
								/* translators: 1: relocated-but-unprotected count, 2: source-residue count, 3: orphan directory count */
								esc_html__( 'Health: %1$d relocated file(s) are no longer protected, %2$d relocated file(s) still have a public copy, %3$d orphan dir(s) left from an interrupted operation. Use the buttons below to clean these up — they are excluded from the pending count and will not be touched by re-running the migration.', 'open-access-sso' ),
								(int) $oasso_counts['unprotected'],
								(int) $oasso_counts['residue'],
								(int) $oasso_counts['orphans']
							);
							?>
						</p>
						<?php if ( $oasso_counts['unprotected'] > 0 ) : ?>
							<button type="button" class="button" id="oasso-media-restore-unprotected" data-scope="unprotected" data-nonce="<?php echo esc_attr( wp_create_nonce( 'oasso-media-batch' ) ); ?>">
								<?php printf( /* translators: %d: relocated-but-unprotected count */ esc_html__( 'Restore these unprotected files (%d)', 'open-access-sso' ), (int) $oasso_counts['unprotected'] ); ?>
							</button>
						<?php endif; ?>
						<?php if ( $oasso_counts['residue'] > 0 ) : ?>
							<button type="button" class="button" id="oasso-media-residue-cleanup" data-nonce="<?php echo esc_attr( wp_create_nonce( 'oasso-media-batch' ) ); ?>">
								<?php printf( /* translators: %d: source-residue count */ esc_html__( 'Remove public copies (%d)', 'open-access-sso' ), (int) $oasso_counts['residue'] ); ?>
							</button>
						<?php endif; ?>
						<?php if ( $oasso_counts['orphans'] > 0 ) : ?>
							<button type="button" class="button" id="oasso-media-sweep" data-nonce="<?php echo esc_attr( wp_create_nonce( 'oasso-media-batch' ) ); ?>">
								<?php printf( /* translators: %d: orphan directory count */ esc_html__( 'Sweep orphan directories (%d)', 'open-access-sso' ), (int) $oasso_counts['orphans'] ); ?>
							</button>
						<?php endif; ?>
						<p><span id="oasso-media-health-status" class="oasso-health-status"></span></p>
					<?php endif; ?>
					<p class="description"><?php esc_html_e( 'Relocation follows the page\'s own restriction settings (the meta box on the page). Category/tag-based restriction gates page access but does not relocate attached files.', 'open-access-sso' ); ?></p>
					<p class="description"><?php esc_html_e( 'After relocating or restoring, purge your page cache / CDN — cached HTML may still reference the old URLs.', 'open-access-sso' ); ?></p>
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
