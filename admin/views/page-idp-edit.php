<?php
/**
 * IdP edit/add view — form for configuring a single Identity Provider.
 *
 * @package OpenAccessSSO
 * @since   1.0.0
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

	<!-- Metadata Import Section -->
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

				<tr>
					<th scope="row">
						<label for="idp_entity_id"><?php esc_html_e( 'Entity ID', 'open-access-sso' ); ?></label>
					</th>
					<td>
						<input type="url" name="idp_entity_id" id="idp_entity_id" class="regular-text"
								value="<?php echo esc_attr( $config['entity_id'] ); ?>"
								placeholder="https://idp.example.com/entity">
							<p class="description"><?php esc_html_e( 'The IdP\'s unique SAML identifier (the Issuer value in its responses). It must match what the IdP sends exactly, or assertions are rejected.', 'open-access-sso' ); ?></p>
					</td>
				</tr>

				<tr>
					<th scope="row">
						<label for="idp_metadata_url"><?php esc_html_e( 'Metadata URL', 'open-access-sso' ); ?></label>
					</th>
					<td>
						<input type="url" name="idp_metadata_url" id="idp_metadata_url" class="regular-text"
								value="<?php echo esc_attr( $config['metadata_url'] ?? '' ); ?>"
								placeholder="https://idp.example.com/metadata">
						<p class="description">
							<?php esc_html_e( 'Optional. The IdP metadata endpoint, used by the Certificate Management checks below to detect a rotated signing certificate. This is usually a different URL from the Entity ID.', 'open-access-sso' ); ?>
						</p>
					</td>
				</tr>

				<tr>
					<th scope="row">
						<label for="idp_sso_url"><?php esc_html_e( 'SSO URL', 'open-access-sso' ); ?></label>
					</th>
					<td>
						<input type="url" name="idp_sso_url" id="idp_sso_url" class="regular-text"
								value="<?php echo esc_attr( $config['sso_url'] ); ?>"
								placeholder="https://idp.example.com/sso">
						<p class="description">
							<?php esc_html_e( 'The IdP endpoint that this site sends the AuthnRequest to when starting login. Required for SSO to work.', 'open-access-sso' ); ?>
						</p>
					</td>
				</tr>

				<tr>
					<th scope="row">
						<label for="idp_slo_url"><?php esc_html_e( 'SLO URL', 'open-access-sso' ); ?></label>
					</th>
					<td>
						<input type="url" name="idp_slo_url" id="idp_slo_url" class="regular-text"
								value="<?php echo esc_attr( $config['slo_url'] ); ?>"
								placeholder="https://idp.example.com/slo">
						<p class="description">
							<?php esc_html_e( 'The IdP endpoint used for Single Logout. Optional; leave blank to log users out of WordPress only without notifying the IdP.', 'open-access-sso' ); ?>
						</p>
					</td>
				</tr>

				<tr>
					<th scope="row">
						<label for="idp_certificate"><?php esc_html_e( 'X.509 Certificate', 'open-access-sso' ); ?></label>
					</th>
					<td>
						<textarea name="idp_certificate" id="idp_certificate" rows="8" class="large-text code"
									placeholder="<?php esc_attr_e( 'Paste the IdP X.509 certificate here (PEM format or base64 body only).', 'open-access-sso' ); ?>"><?php echo esc_textarea( $config['certificate'] ); ?></textarea>
							<p class="description"><?php esc_html_e( 'The IdP\'s public signing certificate, used to verify SAML response signatures. Paste a full PEM block (including the BEGIN/END lines) or just the base64 body. Importing metadata fills this in for you.', 'open-access-sso' ); ?></p>
					</td>
				</tr>

				<?php if ( ! empty( $config['cert_fingerprint'] ) ) : ?>
				<tr>
					<th scope="row">
						<?php esc_html_e( 'Certificate Fingerprint', 'open-access-sso' ); ?>
					</th>
					<td>
						<code style="word-break: break-all;"><?php echo esc_html( $config['cert_fingerprint'] ); ?></code>
						<p class="description"><?php esc_html_e( 'SHA-256 fingerprint of the currently stored certificate.', 'open-access-sso' ); ?></p>
					</td>
				</tr>
				<?php endif; ?>

				<tr>
					<th scope="row">
						<?php esc_html_e( 'Certificate Pinning', 'open-access-sso' ); ?>
					</th>
					<td>
						<label for="idp_cert_pinned">
							<input type="checkbox" name="idp_cert_pinned" id="idp_cert_pinned" value="1"
									<?php checked( $config['cert_pinned'] ); ?>>
							<?php esc_html_e( 'Pin this certificate', 'open-access-sso' ); ?>
						</label>
						<p class="description">
							<?php esc_html_e( 'Pinning anchors this IdP to the fingerprint of the certificate on this form at the moment you save. Signature verification fails if the stored certificate ever stops matching that anchor, and automatic rotation (Auto Trust / Grace Period) is disabled — a rotated certificate is queued for your approval instead. Only explicit actions move the anchor: saving this form, approving a pending certificate, or re-importing metadata.', 'open-access-sso' ); ?>
						</p>
					</td>
				</tr>

				<?php if ( ! empty( $config['cert_pinned'] ) && ! empty( $config['pinned_fingerprint'] ) ) : ?>
				<tr>
					<th scope="row">
						<?php esc_html_e( 'Pinned Fingerprint (anchor)', 'open-access-sso' ); ?>
					</th>
					<td>
						<code style="word-break: break-all;"><?php echo esc_html( $config['pinned_fingerprint'] ); ?></code>
						<p class="description"><?php esc_html_e( 'The fingerprint this IdP is anchored to. Compare it with the certificate fingerprint above; they match on a healthy install.', 'open-access-sso' ); ?></p>
						<?php if ( ( $config['cert_fingerprint'] ?? '' ) !== $config['pinned_fingerprint'] ) : ?>
						<p style="color: #d63638; font-weight: 600;">
							<?php esc_html_e( 'Warning: the stored certificate does not match the pinned fingerprint. SAML sign-ins for this IdP will fail until you re-save this form (re-pin) or restore the anchored certificate.', 'open-access-sso' ); ?>
						</p>
						<?php endif; ?>
					</td>
				</tr>
				<?php endif; ?>

				<!-- Certificate Management -->
				<tr>
					<th colspan="2">
						<h3 style="margin-bottom: 0;"><?php esc_html_e( 'Certificate Management', 'open-access-sso' ); ?></h3>
					</th>
				</tr>

				<tr>
					<th scope="row">
						<label for="cert_rotation_strategy"><?php esc_html_e( 'Rotation Strategy', 'open-access-sso' ); ?></label>
					</th>
					<td>
						<select name="cert_rotation_strategy" id="cert_rotation_strategy">
							<option value="manual" <?php selected( $config['cert_rotation_strategy'], 'manual' ); ?>>
								<?php esc_html_e( 'Manual', 'open-access-sso' ); ?>
							</option>
							<option value="auto_trust" <?php selected( $config['cert_rotation_strategy'], 'auto_trust' ); ?>>
								<?php esc_html_e( 'Auto Trust', 'open-access-sso' ); ?>
							</option>
							<option value="grace_period" <?php selected( $config['cert_rotation_strategy'], 'grace_period' ); ?>>
								<?php esc_html_e( 'Grace Period', 'open-access-sso' ); ?>
							</option>
							<option value="require_approval" <?php selected( $config['cert_rotation_strategy'], 'require_approval' ); ?>>
								<?php esc_html_e( 'Require Approval', 'open-access-sso' ); ?>
							</option>
						</select>
						<p id="oasso-pin-strategy-warning" style="color: #d63638; font-weight: 600; <?php echo ( ! empty( $config['cert_pinned'] ) && in_array( $config['cert_rotation_strategy'], array( 'auto_trust', 'grace_period' ), true ) ) ? '' : 'display:none;'; ?>">
							<?php esc_html_e( 'This IdP is pinned — Auto Trust and Grace Period cannot rotate its certificate. A new certificate will be queued for your approval instead.', 'open-access-sso' ); ?>
						</p>
						<p class="description">
							<?php esc_html_e( 'What to do when a new signing certificate is detected at the metadata URL. Manual: notify the admin and keep using the current certificate (re-import by hand). Auto Trust: replace the stored certificate immediately (overrides pinning — avoid for pinned IdPs). Grace Period: trust both old and new certificates for the number of days set below, then auto-promote the new one. Require Approval: queue the new certificate for you to approve under Pending Certificates before it is trusted (recommended for pinned IdPs).', 'open-access-sso' ); ?>
						</p>
					</td>
				</tr>

				<tr id="oasso-cert-grace-days-row" style="<?php echo 'grace_period' === $config['cert_rotation_strategy'] ? '' : 'display:none;'; ?>">
					<th scope="row">
						<label for="cert_grace_days"><?php esc_html_e( 'Grace Period Days', 'open-access-sso' ); ?></label>
					</th>
					<td>
						<input type="number" name="cert_grace_days" id="cert_grace_days"
							min="1" max="90" value="<?php echo absint( $config['cert_grace_days'] ); ?>"
							class="small-text">
						<p class="description">
							<?php esc_html_e( 'Number of days both old and new certificates are trusted simultaneously during rotation (1–90).', 'open-access-sso' ); ?>
						</p>
					</td>
				</tr>

				<tr>
					<th scope="row">
						<label for="cert_rotation_cron"><?php esc_html_e( 'Automatic Check', 'open-access-sso' ); ?></label>
					</th>
					<td>
						<select name="cert_rotation_cron" id="cert_rotation_cron">
							<option value="disabled" <?php selected( $config['cert_rotation_cron'], 'disabled' ); ?>>
								<?php esc_html_e( 'Disabled', 'open-access-sso' ); ?>
							</option>
							<option value="daily" <?php selected( $config['cert_rotation_cron'], 'daily' ); ?>>
								<?php esc_html_e( 'Daily', 'open-access-sso' ); ?>
							</option>
							<option value="weekly" <?php selected( $config['cert_rotation_cron'], 'weekly' ); ?>>
								<?php esc_html_e( 'Weekly', 'open-access-sso' ); ?>
							</option>
						</select>
						<p class="description">
							<?php esc_html_e( 'How often a scheduled background task fetches the Metadata URL above to look for a rotated certificate, applying the rotation strategy when one is found. Requires a Metadata URL to be set.', 'open-access-sso' ); ?>
						</p>
					</td>
				</tr>

				<?php if ( $is_edit ) : ?>
				<tr>
					<th scope="row">
						<?php esc_html_e( 'Check Now', 'open-access-sso' ); ?>
					</th>
					<td>
						<button type="button" class="button button-secondary oasso-cert-check-now"
							data-slug="<?php echo esc_attr( $idp_slug ); ?>"
							data-nonce="<?php echo esc_attr( wp_create_nonce( 'oasso-check-cert-' . $idp_slug ) ); ?>">
							<?php esc_html_e( 'Check Certificate', 'open-access-sso' ); ?>
						</button>
						<span class="oasso-cert-check-result" style="margin-left: 10px;"></span>
							<p class="description"><?php esc_html_e( 'Fetch the Metadata URL now and run the rotation strategy if a new certificate is found, without waiting for the scheduled check.', 'open-access-sso' ); ?></p>
						<?php if ( ! empty( $config['last_cert_check'] ) ) : ?>
						<p class="description">
							<?php
							printf(
								/* translators: %s: date/time of last check */
								esc_html__( 'Last checked: %s', 'open-access-sso' ),
								esc_html( $config['last_cert_check'] )
							);
							?>
						</p>
						<?php endif; ?>
					</td>
				</tr>
				<?php endif; ?>

				<?php if ( ! empty( $config['pending_certificates'] ) ) : ?>
				<tr>
					<th scope="row">
						<?php esc_html_e( 'Pending Certificates', 'open-access-sso' ); ?>
					</th>
					<td>
						<p class="description"><?php esc_html_e( 'New certificates detected at the metadata URL that are awaiting a decision. Approve one to make it the active signing certificate; reject one to discard it and keep the current certificate.', 'open-access-sso' ); ?></p>
							<table class="widefat striped">
							<thead>
								<tr>
									<th><?php esc_html_e( 'Fingerprint', 'open-access-sso' ); ?></th>
									<th><?php esc_html_e( 'Detected', 'open-access-sso' ); ?></th>
									<th><?php esc_html_e( 'Status', 'open-access-sso' ); ?></th>
									<th><?php esc_html_e( 'Actions', 'open-access-sso' ); ?></th>
								</tr>
							</thead>
							<tbody>
								<?php foreach ( $config['pending_certificates'] as $pending ) : ?>
								<tr>
									<td><code style="word-break:break-all;"><?php echo esc_html( $pending['fingerprint'] ?? '' ); ?></code></td>
									<td><?php echo esc_html( $pending['detected_at'] ?? '' ); ?></td>
									<td><?php echo esc_html( $pending['status'] ?? 'pending' ); ?></td>
									<td>
										<form method="post" action="<?php echo esc_url( admin_url( 'admin.php' ) ); ?>" style="display:inline;">
											<?php wp_nonce_field( 'oasso-cert-action-' . $idp_slug ); ?>
											<input type="hidden" name="oasso_action" value="approve_cert">
											<input type="hidden" name="idp_slug" value="<?php echo esc_attr( $idp_slug ); ?>">
											<input type="hidden" name="cert_fingerprint" value="<?php echo esc_attr( $pending['fingerprint'] ?? '' ); ?>">
											<button type="submit" class="button button-small button-primary">
												<?php esc_html_e( 'Approve', 'open-access-sso' ); ?>
											</button>
										</form>
										<form method="post" action="<?php echo esc_url( admin_url( 'admin.php' ) ); ?>" style="display:inline; margin-left: 4px;">
											<?php wp_nonce_field( 'oasso-cert-action-' . $idp_slug ); ?>
											<input type="hidden" name="oasso_action" value="reject_cert">
											<input type="hidden" name="idp_slug" value="<?php echo esc_attr( $idp_slug ); ?>">
											<input type="hidden" name="cert_fingerprint" value="<?php echo esc_attr( $pending['fingerprint'] ?? '' ); ?>">
											<button type="submit" class="button button-small">
												<?php esc_html_e( 'Reject', 'open-access-sso' ); ?>
											</button>
										</form>
									</td>
								</tr>
								<?php endforeach; ?>
							</tbody>
						</table>
					</td>
				</tr>
				<?php endif; ?>

				<tr>
					<th scope="row">
						<label for="idp_sso_binding"><?php esc_html_e( 'SSO Binding', 'open-access-sso' ); ?></label>
					</th>
					<td>
						<p class="description"><?php esc_html_e( 'How the AuthnRequest is sent to the SSO URL. HTTP-Redirect is the common default; choose HTTP-POST only if your IdP requires it. Match the binding the IdP advertises for its SSO endpoint.', 'open-access-sso' ); ?></p>
							<select name="idp_sso_binding" id="idp_sso_binding">
							<option value="redirect" <?php selected( $config['sso_binding'], 'redirect' ); ?>>
								<?php esc_html_e( 'HTTP-Redirect', 'open-access-sso' ); ?>
							</option>
							<option value="post" <?php selected( $config['sso_binding'], 'post' ); ?>>
								<?php esc_html_e( 'HTTP-POST', 'open-access-sso' ); ?>
							</option>
						</select>
					</td>
				</tr>

				<tr>
					<th scope="row">
						<label for="idp_slo_binding"><?php esc_html_e( 'SLO Binding', 'open-access-sso' ); ?></label>
					</th>
					<td>
						<p class="description"><?php esc_html_e( 'How logout messages are exchanged with the SLO URL. Only used when an SLO URL is set; match the binding the IdP advertises for its logout endpoint.', 'open-access-sso' ); ?></p>
							<select name="idp_slo_binding" id="idp_slo_binding">
							<option value="redirect" <?php selected( $config['slo_binding'], 'redirect' ); ?>>
								<?php esc_html_e( 'HTTP-Redirect', 'open-access-sso' ); ?>
							</option>
							<option value="post" <?php selected( $config['slo_binding'], 'post' ); ?>>
								<?php esc_html_e( 'HTTP-POST', 'open-access-sso' ); ?>
							</option>
						</select>
					</td>
				</tr>

				<tr>
					<th scope="row">
						<label for="idp_nameid_format"><?php esc_html_e( 'NameID Format', 'open-access-sso' ); ?></label>
					</th>
					<td>
						<p class="description"><?php esc_html_e( 'The NameID format this site requests for the user identifier in the AuthnRequest. It must be one the IdP supports. Email Address is the most common; persistent or transient formats supply an opaque ID rather than an email.', 'open-access-sso' ); ?></p>
							<select name="idp_nameid_format" id="idp_nameid_format">
							<?php foreach ( $nameid_formats as $value => $label ) : ?>
								<option value="<?php echo esc_attr( $value ); ?>" <?php selected( $config['nameid_format'], $value ); ?>>
									<?php echo esc_html( $label ); ?>
								</option>
							<?php endforeach; ?>
						</select>
					</td>
				</tr>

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
		<p class="description">
			<?php esc_html_e( 'Map SAML assertion attributes from this IdP to WordPress user profile fields. Mapped values are written on each login; changing an existing user\'s email also requires the "Allow email overwrite" setting to be enabled. Run a Test Connection from the IdP list first to populate the attribute dropdowns with the exact names this IdP sends.', 'open-access-sso' ); ?>
		</p>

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
				<?php esc_html_e( 'No test results found. Run a test connection from the IdP list to populate attribute dropdowns.', 'open-access-sso' ); ?>
			</p>
		<?php endif; ?>

		<form method="post" action="<?php echo esc_url( admin_url( 'admin.php' ) ); ?>" id="oasso-attr-map-form">
			<?php wp_nonce_field( 'oasso-save-attr-map' ); ?>
			<input type="hidden" name="oasso_action" value="save_attr_map" />
			<input type="hidden" name="idp_slug" value="<?php echo esc_attr( $idp_slug ); ?>" />

			<?php
			// Set up variables for the shared partial.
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
		// name containing </script> cannot break out of this inline-script block;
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
