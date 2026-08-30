<?php
/**
 * IdP edit/add view — form for configuring a single Identity Provider.
 *
 * @package OpenAccessSSO
 * @since   1.0.0
 * @since   3.0.0 Protocol-specific fields moved into admin/views/partials/
 *                idp-fields-{saml,oidc}.php; this file now renders the
 *                fields shared by every protocol plus the protocol switch.
 *
 * @var string     $idp_slug   The IdP slug (empty for new IdPs).
 * @var array|null $idp_config The existing IdP configuration, or null for new IdPs.
 */

// Prevent direct access.
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound -- View partials are include()d inside Admin render methods; their variables are method-scoped locals, not globals.

if ( ! current_user_can( 'manage_options' ) ) {
	return;
}

$is_edit    = ! empty( $idp_slug ) && null !== $idp_config;
$page_title = $is_edit
	? __( 'Edit Identity Provider', 'open-access-sso' )
	: __( 'Add New Identity Provider', 'open-access-sso' );

// Defaults for a new IdP.
$defaults = array(
	'name'                   => '',
	'entity_id'              => '',
	'sso_url'                => '',
	'slo_url'                => '',
	'certificate'            => '',
	'cert_fingerprint'       => '',
	'pinned_fingerprint'     => '',
	'cert_pinned'            => false,
	'cert_rotation_strategy' => 'manual',
	'cert_rotation_cron'     => 'disabled',
	'cert_grace_days'        => 7,
	'pending_certificates'   => array(),
	'last_cert_check'        => '',
	'sso_binding'            => 'redirect',
	'slo_binding'            => 'redirect',
	'nameid_format'          => 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress',
	'enabled'                => true,
);

$config = $is_edit ? wp_parse_args( $idp_config, $defaults ) : $defaults;

// Computed once, here, so both the Metadata Import gate (SAML-only) below
// and the protocol switch/lock further down in the form can read it —
// hoisted above everything else that depends on it rather than left where
// it was first needed, so there is exactly one place this is decided.
$oasso_protocol = $config['protocol'] ?? 'saml';

// Load redirect rules for this IdP (only on edit).
$redirect_rules   = array();
$redirect_default = '';
if ( $is_edit ) {
	$redirect_rules   = \OpenAccessSSO\Redirect_Rules::get_rules( $idp_slug );
	$redirect_default = \OpenAccessSSO\Redirect_Rules::get_default_url( $idp_slug );
}

// Load WordPress roles for redirect rule role dropdowns.
$redirect_wp_roles = wp_roles()->get_names();

// Load known SAML attributes from test results for redirect rules.
$redirect_known_attrs = array();
$redirect_test_results = get_user_meta( get_current_user_id(), 'oasso_test_results', true );
if ( is_array( $redirect_test_results ) && ! empty( $idp_slug ) && isset( $redirect_test_results[ $idp_slug ] ) ) {
	$tr = $redirect_test_results[ $idp_slug ];
	if ( ! empty( $tr['attributes'] ) && is_array( $tr['attributes'] ) ) {
		$redirect_known_attrs = array_keys( $tr['attributes'] );
	}
}
$has_redirect_attrs = ! empty( $redirect_known_attrs );

$nameid_formats = array(
	'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress' => __( 'Email Address', 'open-access-sso' ),
	'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent' => __( 'Persistent', 'open-access-sso' ),
	'urn:oasis:names:tc:SAML:2.0:nameid-format:transient'  => __( 'Transient', 'open-access-sso' ),
	'urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified' => __( 'Unspecified', 'open-access-sso' ),
	'urn:oasis:names:tc:SAML:1.1:nameid-format:WindowsDomainQualifiedName' => __( 'Windows Domain Qualified Name', 'open-access-sso' ),
);

$back_url = admin_url( 'admin.php?page=open-access-sso&tab=idp' );
?>

<div class="oasso-idp-edit">

	<p>
		<a href="<?php echo esc_url( $back_url ); ?>">&larr; <?php esc_html_e( 'Back to IdP List', 'open-access-sso' ); ?></a>
	</p>

	<h2><?php echo esc_html( $page_title ); ?></h2>

	<?php if ( 'saml' === $oasso_protocol ) : ?>
	<!-- Metadata Import Section. SAML-only: metadata XML has no OIDC
	     equivalent (OIDC discovery, on the OIDC fields partial, is the
	     analogous action for that protocol), and handle_import_metadata()
	     only ever touches SAML-specific fields. -->
	<div class="oasso-section">
		<h3><?php esc_html_e( 'Import from Metadata', 'open-access-sso' ); ?></h3>
		<p class="description">
			<?php esc_html_e( 'Upload the IdP metadata XML file or fetch a metadata URL to auto-fill the Entity ID, SSO/SLO URLs, and signing certificate below. Importing overwrites only those metadata-derived fields; your name, bindings, NameID format, and branding are preserved.', 'open-access-sso' ); ?>
		</p>

		<form method="post" enctype="multipart/form-data" action="<?php echo esc_url( admin_url( 'admin.php' ) ); ?>">
			<?php wp_nonce_field( 'oasso-import-metadata' ); ?>
			<input type="hidden" name="oasso_action" value="import_metadata">

			<table class="form-table">
				<tr>
					<th scope="row">
						<label for="metadata_file"><?php esc_html_e( 'XML File', 'open-access-sso' ); ?></label>
					</th>
					<td>
						<input type="file" name="metadata_file" id="metadata_file" accept=".xml,application/xml,text/xml">
						<span class="oasso-file-name"></span>
					</td>
				</tr>
				<tr>
					<th scope="row">
						<label for="metadata_url"><?php esc_html_e( 'Or Metadata URL', 'open-access-sso' ); ?></label>
					</th>
					<td>
						<input type="url" name="metadata_url" id="metadata_url" class="regular-text"
								value="<?php echo esc_attr( $config['metadata_url'] ?? '' ); ?>"
								placeholder="https://idp.example.com/metadata">
					</td>
				</tr>
			</table>

			<p class="submit">
				<button type="submit" class="button button-secondary">
					<?php esc_html_e( 'Import Metadata', 'open-access-sso' ); ?>
				</button>
			</p>
		</form>
	</div>

	<hr>
	<?php endif; ?>

	<!-- Manual Configuration Form -->
	<div class="oasso-section">
		<h3><?php esc_html_e( 'IdP Configuration', 'open-access-sso' ); ?></h3>

		<form method="post" action="<?php echo esc_url( admin_url( 'admin.php' ) ); ?>" id="oasso-idp-form">
			<?php wp_nonce_field( 'oasso-save-idp' ); ?>
			<input type="hidden" name="oasso_action" value="save_idp">
			<input type="hidden" name="idp_slug" value="<?php echo esc_attr( $idp_slug ); ?>">

			<table class="form-table">
				<tr>
					<th scope="row">
						<label for="idp_name"><?php esc_html_e( 'IdP Name', 'open-access-sso' ); ?> <span class="required">*</span></label>
					</th>
					<td>
						<input type="text" name="idp_name" id="idp_name" class="regular-text"
								value="<?php echo esc_attr( $config['name'] ); ?>" required>
						<p class="description">
							<?php esc_html_e( 'A friendly name for this Identity Provider (e.g. "Company Okta" or "Azure AD").', 'open-access-sso' ); ?>
						</p>
					</td>
				</tr>

				<?php
				// Protocol is chosen once, at creation, and is immutable after
				// that (Admin::handle_save_idp() enforces this server-side —
				// the UI hiding the control below is not itself a check). The
				// SAML-specific and OIDC-specific fields below live in their
				// own partials so this file doesn't have to branch on
				// protocol for every field; see admin/views/partials/.
				// ($oasso_protocol itself is computed once, near the top of
				// this file, before it is first needed by the Metadata
				// Import gate.)
				?>

				<?php if ( $is_edit ) : ?>
				<input type="hidden" name="protocol" value="<?php echo esc_attr( $oasso_protocol ); ?>" />
				<?php else : ?>
				<tr>
					<th scope="row"><?php esc_html_e( 'Protocol', 'open-access-sso' ); ?></th>
					<td>
						<label>
							<input type="radio" name="protocol" value="saml" checked="checked" />
							<?php esc_html_e( 'SAML 2.0', 'open-access-sso' ); ?>
						</label><br />
						<label>
							<input type="radio" name="protocol" value="oidc" />
							<?php esc_html_e( 'OpenID Connect', 'open-access-sso' ); ?>
						</label>
						<p class="description">
							<?php esc_html_e( 'This cannot be changed later. To switch protocol, delete this provider and add a new one.', 'open-access-sso' ); ?>
						</p>
						<noscript>
							<p class="description">
								<?php esc_html_e( 'JavaScript is required for the field set below to switch automatically when you choose a protocol. Without it, only the SAML 2.0 fields are shown here: to configure an OpenID Connect provider, save this form now, then edit the new provider — its OpenID Connect fields will then be shown.', 'open-access-sso' ); ?>
							</p>
						</noscript>
					</td>
				</tr>
				<?php endif; ?>

				<?php
				/*
				 * On the "Add New IdP" screen the admin has not chosen a
				 * protocol server-side yet — $oasso_protocol is only a
				 * default — so BOTH partials are rendered, each once, in
				 * its own <tbody> (a <table> may contain more than one;
				 * the loose <tr>s elsewhere in this table are simply
				 * wrapped in an anonymous one by the browser). oasso-admin.js's
				 * initProtocolToggle() shows/hides them as the radio above
				 * changes. Without JavaScript the OIDC tbody's `hidden`
				 * attribute (a plain HTML attribute, not JS-applied) is
				 * the only thing in effect, so the SAML fields are what
				 * shows by default — matching the SAML radio being
				 * checked by default above — and the noscript note points
				 * a no-JS admin who wants OIDC at the save-then-edit path
				 * that already works.
				 *
				 * Whichever tbody stays hidden is still submitted with the
				 * form (the `hidden` attribute does not remove a field from
				 * POST — only `disabled` does), but that cannot pollute
				 * stored config: Admin::handle_save_idp() decides the
				 * protocol for a new IdP from the single posted `protocol`
				 * radio value alone, and only calls
				 * collect_oidc_post_data() — the only path that reads any
				 * oidc_* field — when that resolved protocol is 'oidc'.
				 * The SAML-shaped top-level fields (entity_id, sso_url, …)
				 * are stored regardless of protocol, same as before this
				 * fix, but are simply never read back for an OIDC IdP.
				 *
				 * On an existing IdP nothing here changes: protocol is
				 * immutable (enforced server-side, not just hidden in the
				 * UI) and exactly one partial — the stored protocol's —
				 * is rendered, same as before this fix.
				 */
				?>
				<?php if ( $is_edit ) : ?>
					<?php require __DIR__ . '/partials/idp-fields-' . ( 'oidc' === $oasso_protocol ? 'oidc' : 'saml' ) . '.php'; ?>
				<?php else : ?>
					<tbody id="oasso-protocol-fields-saml">
						<?php require __DIR__ . '/partials/idp-fields-saml.php'; ?>
					</tbody>
					<tbody id="oasso-protocol-fields-oidc" hidden>
						<?php require __DIR__ . '/partials/idp-fields-oidc.php'; ?>
					</tbody>
				<?php endif; ?>

				<tr>
					<th scope="row">
						<?php esc_html_e( 'Enabled', 'open-access-sso' ); ?>
					</th>
					<td>
						<label for="idp_enabled">
							<input type="checkbox" name="idp_enabled" id="idp_enabled" value="1"
									<?php checked( $config['enabled'] ); ?>>
							<?php esc_html_e( 'Enable this Identity Provider', 'open-access-sso' ); ?>
						</label>
					</td>
				</tr>

				<!-- Button Customization -->
				<tr>
					<th colspan="2">
						<h3 style="margin-bottom: 0;"><?php esc_html_e( 'Login Button Appearance', 'open-access-sso' ); ?></h3>
							<p class="description" style="font-weight: normal;"><?php esc_html_e( 'Controls how this IdP\'s sign-in button looks on the WordPress login screen and in the [oasso_login_button] shortcode.', 'open-access-sso' ); ?></p>
					</th>
				</tr>
				<tr>
					<th scope="row">
						<label for="idp_button_text"><?php esc_html_e( 'Button Text', 'open-access-sso' ); ?></label>
					</th>
					<td>
						<input type="text" name="idp_button_text" id="idp_button_text" class="regular-text"
							value="<?php echo esc_attr( $config['button_text'] ?? '' ); ?>"
							placeholder="<?php
							/* translators: %s: IdP display name (e.g., "Google", "Okta") */
							echo esc_attr( sprintf( __( 'Sign in with %s', 'open-access-sso' ), $config['name'] ?: 'IdP' ) );
							?>">
							<p class="description"><?php esc_html_e( 'Label shown on the login button. Leave blank to use the default shown in the field.', 'open-access-sso' ); ?></p>
					</td>
				</tr>
				<tr>
					<th scope="row">
						<label for="idp_button_bg_color"><?php esc_html_e( 'Background Color', 'open-access-sso' ); ?></label>
					</th>
					<td>
						<input type="color" id="idp_button_bg_color_picker"
							value="<?php echo esc_attr( ! empty( $config['button_bg_color'] ) ? $config['button_bg_color'] : '#2271b1' ); ?>"
							style="vertical-align: middle;">
						<input type="text" name="idp_button_bg_color" id="idp_button_bg_color"
							value="<?php echo esc_attr( $config['button_bg_color'] ?? '' ); ?>"
							placeholder="#2271b1" class="small-text" style="width: 80px; margin-left: 4px;">
						<p class="description">
							<?php esc_html_e( 'Leave empty for default WordPress blue.', 'open-access-sso' ); ?>
						</p>
					</td>
				</tr>
				<tr>
					<th scope="row">
						<label for="idp_button_icon_url"><?php esc_html_e( 'Icon URL', 'open-access-sso' ); ?></label>
					</th>
					<td>
						<input type="text" name="idp_button_icon_url" id="idp_button_icon_url" class="regular-text"
							value="<?php echo esc_url( $config['button_icon_url'] ?? '' ); ?>"
							placeholder="https://example.com/icon.png">
							<p class="description"><?php esc_html_e( 'Optional small icon (e.g. the provider logo) shown on the login button. Use Choose Image to pick from the Media Library, or paste a URL. Leave blank for no icon.', 'open-access-sso' ); ?></p>
						<button type="button" class="button oasso-choose-icon">
							<?php esc_html_e( 'Choose Image', 'open-access-sso' ); ?>
						</button>
						<?php if ( ! empty( $config['button_icon_url'] ) ) : ?>
							<br><img src="<?php echo esc_url( $config['button_icon_url'] ); ?>" alt="" class="oasso-icon-preview" style="max-height: 32px; margin-top: 8px;">
						<?php endif; ?>
					</td>
				</tr>
			</table>

			<p class="submit">
				<button type="submit" class="button button-primary">
					<?php
					echo $is_edit
						? esc_html__( 'Update IdP', 'open-access-sso' )
						: esc_html__( 'Add IdP', 'open-access-sso' );
					?>
				</button>
				<a href="<?php echo esc_url( $back_url ); ?>" class="button">
					<?php esc_html_e( 'Cancel', 'open-access-sso' ); ?>
				</a>
			</p>
		</form>
	</div>

	<?php if ( $is_edit ) : ?>

	<!-- Attribute Mapping -->
	<hr>
	<div class="oasso-section">
		<h3><?php esc_html_e( 'Attribute Mapping', 'open-access-sso' ); ?></h3>
		<?php if ( 'oidc' === $oasso_protocol ) : ?>
			<p class="description">
				<?php esc_html_e( 'Map claims from this provider\'s ID token (and UserInfo response, if enabled above) to WordPress user profile fields. Mapped values are written on each login; changing an existing user\'s email also requires the "Allow email overwrite" setting to be enabled. Run a Test Connection from the IdP list first to populate the claim dropdowns with the exact names this provider sends — including any claim, such as group membership, that only arrives via UserInfo.', 'open-access-sso' ); ?>
			</p>
		<?php else : ?>
			<p class="description">
				<?php esc_html_e( 'Map SAML assertion attributes from this IdP to WordPress user profile fields. Mapped values are written on each login; changing an existing user\'s email also requires the "Allow email overwrite" setting to be enabled. Run a Test Connection from the IdP list first to populate the attribute dropdowns with the exact names this IdP sends.', 'open-access-sso' ); ?>
			</p>
		<?php endif; ?>

		<?php
		// Load existing mapping rules for this IdP.
		$attr_mapping_rules = array();
		$saved_attr_rules   = get_option( 'oasso_attr_map_' . $idp_slug );
		if ( is_array( $saved_attr_rules ) && ! empty( $saved_attr_rules ) ) {
			$attr_mapping_rules = $saved_attr_rules;
		}

		// Load known SAML attributes from test results.
		$attr_known_attrs  = array();
		$attr_test_results = get_user_meta( get_current_user_id(), 'oasso_test_results', true );
		if ( is_array( $attr_test_results ) && isset( $attr_test_results[ $idp_slug ] ) ) {
			$atr = $attr_test_results[ $idp_slug ];
			if ( ! empty( $atr['attributes'] ) && is_array( $atr['attributes'] ) ) {
				$attr_known_attrs = array_keys( $atr['attributes'] );
			}
			array_unshift( $attr_known_attrs, 'NameID' );
		}
		$has_attr_known = ! empty( $attr_known_attrs );

		// Standard WordPress user fields.
		$wp_fields = array(
			'user_email'    => __( 'Email (user_email)', 'open-access-sso' ),
			'user_login'    => __( 'Username (user_login) — new users only', 'open-access-sso' ),
			'user_nicename' => __( 'User Nicename (user_nicename)', 'open-access-sso' ),
			'first_name'    => __( 'First Name (first_name)', 'open-access-sso' ),
			'last_name'     => __( 'Last Name (last_name)', 'open-access-sso' ),
			'display_name'  => __( 'Display Name (display_name)', 'open-access-sso' ),
			'nickname'      => __( 'Nickname (nickname)', 'open-access-sso' ),
			'description'   => __( 'Biographical Info (description)', 'open-access-sso' ),
			'user_url'      => __( 'Website URL (user_url)', 'open-access-sso' ),
			'custom_meta'   => __( 'Custom User Meta...', 'open-access-sso' ),
		);
		?>

		<?php if ( ! $has_attr_known ) : ?>
			<p class="description" style="color: #dba617;">
				<?php
				if ( 'oidc' === $oasso_protocol ) {
					// Was: "Claim names are not auto-discovered for OpenID
					// Connect providers." That was true before Test
					// Connection was extended to OIDC — "Fetch from
					// discovery" (on the fields above) only confirms the
					// provider's endpoints, it never learned claim names.
					// It no longer is: Test Connection now runs a real
					// authorization round trip, including the UserInfo
					// merge, and records the claims it gets back for this
					// screen to read — see Login_Handler::handle_test_initiate_oidc().
					esc_html_e( 'No test results found. Run a Test Connection from the IdP list to populate the claim dropdowns with the exact names this provider sends, or enter a claim name manually below.', 'open-access-sso' );
				} else {
					esc_html_e( 'No test results found. Run a test connection from the IdP list to populate attribute dropdowns.', 'open-access-sso' );
				}
				?>
			</p>
		<?php endif; ?>

		<form method="post" action="<?php echo esc_url( admin_url( 'admin.php' ) ); ?>" id="oasso-attr-map-form">
			<?php wp_nonce_field( 'oasso-save-attr-map' ); ?>
			<input type="hidden" name="oasso_action" value="save_attr_map" />
			<input type="hidden" name="idp_slug" value="<?php echo esc_attr( $idp_slug ); ?>" />

			<?php
			// Set up variables for the shared partial. $oasso_protocol is
			// already in scope (computed near the top of this file) — passed
			// through explicitly rather than left for the partial to infer,
			// so the partial's copy can never drift from what this screen
			// actually knows the provider's protocol to be.
			$oasso_mapping_rules = $attr_mapping_rules;
			$oasso_known_attrs   = $attr_known_attrs;
			$oasso_has_known     = $has_attr_known;
			$oasso_wp_fields     = $wp_fields;
			require __DIR__ . '/partials/attribute-mapping-table.php';
			?>

			<?php submit_button( __( 'Save Attribute Mapping', 'open-access-sso' ), 'primary', 'submit', true ); ?>
		</form>
	</div>

	<?php
	// Pass data config to the enqueued oasso-admin.js via inline script.
	$attr_options_html  = '<option value="">' . esc_js( __( '-- Select Attribute --', 'open-access-sso' ) ) . '</option>';
	foreach ( $attr_known_attrs as $attr ) {
		$attr_options_html .= '<option value="' . esc_attr( $attr ) . '">' . esc_html( $attr ) . '</option>';
	}
	$attr_options_html .= '<option value="__custom__">' . esc_js( __( 'Custom...', 'open-access-sso' ) ) . '</option>';

	$field_options_html = '<option value="">' . esc_js( __( '-- Select --', 'open-access-sso' ) ) . '</option>';
	foreach ( $wp_fields as $fk => $fl ) {
		$field_options_html .= '<option value="' . esc_attr( $fk ) . '">' . esc_html( $fl ) . '</option>';
	}
	?>
	<?php ob_start(); ?>
	window.oassoAttrMapConfig = {
		rowIndex:         <?php echo (int) ( ! empty( $attr_mapping_rules ) ? count( $attr_mapping_rules ) : 0 ); ?>,
		hasKnown:         <?php echo $has_attr_known ? 'true' : 'false'; ?>,
		attrOptionsHtml:  <?php echo wp_json_encode( $attr_options_html ); ?>,
		fieldOptionsHtml: <?php echo wp_json_encode( $field_options_html ); ?>,
		i18n: {
			enterAttr:       <?php echo wp_json_encode( esc_attr__( 'Enter attribute name', 'open-access-sso' ) ); ?>,
			attrPlaceholder: <?php echo wp_json_encode( esc_attr__( 'e.g. emailaddress', 'open-access-sso' ) ); ?>,
			metaPlaceholder: <?php echo wp_json_encode( esc_attr__( 'e.g. department', 'open-access-sso' ) ); ?>,
			remove:          <?php echo wp_json_encode( __( 'Remove', 'open-access-sso' ) ); ?>
		}
	};
	window.oassoRedirectConfig = {
		// knownAttrs are raw IdP-supplied SAML attribute NAMES captured by a Test
		// Connection — untrusted. oasso_inline_json() hex-escapes < > & ' " so a
		// name containing a closing script tag cannot break out of this
		// inline-script block (spelled out rather than written literally:
		// wp_add_inline_script() greps its payload for that substring and
		// emits a "called incorrectly" notice on every page load if it
		// appears, even inside a comment);
		// the JS still receives the exact name after JSON.parse. The runtime sink
		// (buildAttrKeyCell in oasso-admin.js) escapes them again for innerHTML.
		knownAttrs: <?php echo oasso_inline_json( $redirect_known_attrs ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- oasso_inline_json returns breakout-safe JSON. ?>,
		wpRoles:    <?php echo oasso_inline_json( $redirect_wp_roles ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- oasso_inline_json returns breakout-safe JSON. ?>
	};
	<?php wp_add_inline_script( 'oasso-admin', ob_get_clean(), 'before' ); ?>

	<!-- Post-Login Redirect Rules -->
	<hr>
	<div class="oasso-section">
		<h3><?php esc_html_e( 'Post-Login Redirect Rules', 'open-access-sso' ); ?></h3>
		<p class="description">
			<?php esc_html_e( 'Send users to different destinations after a successful SSO login, based on their WordPress role or a SAML attribute value. Rules are evaluated top to bottom and the first match wins; if none match, the Default Redirect URL below is used.', 'open-access-sso' ); ?>
		</p>

		<form method="post" action="<?php echo esc_url( admin_url( 'admin.php' ) ); ?>" id="oasso-redirect-rules-form">
			<?php wp_nonce_field( 'oasso-save-redirect-rules' ); ?>
			<input type="hidden" name="oasso_action" value="save_redirect_rules">
			<input type="hidden" name="idp_slug" value="<?php echo esc_attr( $idp_slug ); ?>">

			<table class="widefat oasso-redirect-rules-table" id="oasso-redirect-rules">
				<thead>
					<tr>
						<th><?php esc_html_e( 'Match On', 'open-access-sso' ); ?></th>
						<th><?php esc_html_e( 'Attribute Key', 'open-access-sso' ); ?></th>
						<th><?php esc_html_e( 'Condition', 'open-access-sso' ); ?></th>
						<th><?php esc_html_e( 'Value', 'open-access-sso' ); ?></th>
						<th><?php esc_html_e( 'Redirect URL', 'open-access-sso' ); ?></th>
						<th></th>
					</tr>
				</thead>
				<tbody id="oasso-redirect-rules-body">
					<?php foreach ( $redirect_rules as $i => $rule ) : ?>
					<tr class="oasso-redirect-rule-row">
						<td>
							<select name="oasso_redirect_rules[<?php echo (int) $i; ?>][match_on]" class="oasso-rule-match-on">
								<option value="role" <?php selected( $rule['match_on'] ?? '', 'role' ); ?>><?php esc_html_e( 'Role', 'open-access-sso' ); ?></option>
								<option value="attribute" <?php selected( $rule['match_on'] ?? '', 'attribute' ); ?>><?php esc_html_e( 'SAML Attribute', 'open-access-sso' ); ?></option>
							</select>
						</td>
						<td>
							<div class="oasso-rule-attr-key" <?php echo ( 'attribute' !== ( $rule['match_on'] ?? '' ) ) ? 'style="display:none;"' : ''; ?>>
								<?php
								$rule_attr = $rule['attribute'] ?? '';
								$is_known_rule_attr = $has_redirect_attrs && in_array( $rule_attr, $redirect_known_attrs, true );
								$is_custom_rule_attr = $has_redirect_attrs && ! $is_known_rule_attr && '' !== $rule_attr;
								?>
								<input type="hidden" name="oasso_redirect_rules[<?php echo (int) $i; ?>][attribute]" class="oasso-rule-attr-value" value="<?php echo esc_attr( $rule_attr ); ?>">
								<?php if ( $has_redirect_attrs ) : ?>
									<select class="oasso-rule-attr-select" data-action="rule-attr-change">
										<option value=""><?php esc_html_e( '-- Select --', 'open-access-sso' ); ?></option>
										<?php foreach ( $redirect_known_attrs as $attr ) : ?>
											<option value="<?php echo esc_attr( $attr ); ?>" <?php selected( $is_known_rule_attr && $rule_attr === $attr ); ?>><?php echo esc_html( $attr ); ?></option>
										<?php endforeach; ?>
										<option value="__custom__" <?php selected( $is_custom_rule_attr ); ?>><?php esc_html_e( 'Custom...', 'open-access-sso' ); ?></option>
									</select>
									<input type="text" class="oasso-rule-attr-custom" value="<?php echo esc_attr( $is_custom_rule_attr ? $rule_attr : '' ); ?>" placeholder="<?php esc_attr_e( 'Enter attribute name', 'open-access-sso' ); ?>" style="<?php echo $is_custom_rule_attr ? 'margin-top:4px;' : 'display:none;'; ?>">
								<?php else : ?>
									<input type="text" class="oasso-rule-attr-text" value="<?php echo esc_attr( $rule_attr ); ?>" placeholder="<?php esc_attr_e( 'e.g. groups', 'open-access-sso' ); ?>" data-action="rule-attr-sync">
								<?php endif; ?>
							</div>
						</td>
						<td>
							<select name="oasso_redirect_rules[<?php echo (int) $i; ?>][condition]">
								<option value="equals" <?php selected( $rule['condition'] ?? '', 'equals' ); ?>><?php esc_html_e( 'Equals', 'open-access-sso' ); ?></option>
								<option value="contains" <?php selected( $rule['condition'] ?? '', 'contains' ); ?>><?php esc_html_e( 'Contains', 'open-access-sso' ); ?></option>
								<option value="regex" <?php selected( $rule['condition'] ?? '', 'regex' ); ?>><?php esc_html_e( 'Regex', 'open-access-sso' ); ?></option>
							</select>
						</td>
						<td class="oasso-rule-value-cell">
							<?php $is_role = ( 'role' === ( $rule['match_on'] ?? '' ) ); ?>
							<input type="hidden" name="oasso_redirect_rules[<?php echo (int) $i; ?>][value]" class="oasso-rule-value-hidden" value="<?php echo esc_attr( $rule['value'] ?? '' ); ?>">
							<select class="oasso-rule-value-role" <?php echo ! $is_role ? 'style="display:none;"' : ''; ?>>
								<option value=""><?php esc_html_e( '-- Select Role --', 'open-access-sso' ); ?></option>
								<?php foreach ( $redirect_wp_roles as $role_slug => $role_name ) : ?>
									<option value="<?php echo esc_attr( $role_slug ); ?>" <?php selected( $rule['value'] ?? '', $role_slug ); ?>>
										<?php echo esc_html( $role_name ); ?>
									</option>
								<?php endforeach; ?>
							</select>
							<input type="text" class="oasso-rule-value-text" value="<?php echo esc_attr( ! $is_role ? ( $rule['value'] ?? '' ) : '' ); ?>"
								placeholder="<?php esc_attr_e( 'e.g. group-name', 'open-access-sso' ); ?>"
								<?php echo $is_role ? 'style="display:none;"' : ''; ?>>
						</td>
						<td>
							<input type="text" name="oasso_redirect_rules[<?php echo (int) $i; ?>][redirect]"
								value="<?php echo esc_attr( $rule['redirect'] ?? '' ); ?>"
								placeholder="<?php esc_attr_e( '/dashboard', 'open-access-sso' ); ?>">
						</td>
						<td>
							<button type="button" class="button oasso-remove-redirect-rule">&times;</button>
						</td>
					</tr>
					<?php endforeach; ?>
				</tbody>
			</table>

			<p>
				<button type="button" class="button" id="oasso-add-redirect-rule">
					<?php esc_html_e( '+ Add Rule', 'open-access-sso' ); ?>
				</button>
			</p>

			<table class="form-table">
				<tr>
					<th scope="row">
						<label for="oasso_redirect_default"><?php esc_html_e( 'Default Redirect URL', 'open-access-sso' ); ?></label>
					</th>
					<td>
						<input type="text" name="oasso_redirect_default" id="oasso_redirect_default" class="regular-text"
							value="<?php echo esc_attr( $redirect_default ); ?>"
							placeholder="<?php esc_attr_e( 'Leave empty to use relay state', 'open-access-sso' ); ?>">
						<p class="description">
							<?php esc_html_e( 'Where to send users when no rule above matches. Accepts a relative path (e.g. /dashboard) or a full URL. Leave empty to use the original requested page (RelayState), falling back to the site home.', 'open-access-sso' ); ?>
						</p>
					</td>
				</tr>
			</table>

			<?php submit_button( __( 'Save Redirect Rules', 'open-access-sso' ) ); ?>
		</form>
	</div>
	<?php endif; ?>

	<?php // Redirect config is included in oassoRedirectConfig above. ?>

</div>
