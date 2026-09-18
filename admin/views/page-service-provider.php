<?php
/**
 * Service Provider view — SP metadata display and SP settings.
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

// SP metadata values.
$entity_id = home_url( '/' );
$acs_url   = home_url( '/?oasso_acs=1' );
$slo_url   = home_url( '/?oasso_slo=1' );

// Attempt to generate full metadata XML.
$metadata_xml   = '';
$metadata_error = '';

if ( class_exists( '\OpenAccessSSO\SAML_SP' ) ) {
	try {
		$saml_sp      = new \OpenAccessSSO\SAML_SP();
		$metadata_xml = $saml_sp->generate_metadata();
	} catch ( \Exception $e ) {
		$metadata_error = $e->getMessage();
	}
} else {
	$metadata_xml = '<?xml version="1.0" encoding="UTF-8"?>' . "\n"
		. '<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"' . "\n"
		. '                     entityID="' . esc_attr( $entity_id ) . '">' . "\n"
		. '  <md:SPSSODescriptor' . "\n"
		. '      AuthnRequestsSigned="false"' . "\n"
		. '      WantAssertionsSigned="true"' . "\n"
		. '      protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">' . "\n"
		. '    <md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress</md:NameIDFormat>' . "\n"
		. '    <md:AssertionConsumerService' . "\n"
		. '        Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"' . "\n"
		. '        Location="' . esc_attr( $acs_url ) . '"' . "\n"
		. '        index="1" />' . "\n"
		. '    <md:SingleLogoutService' . "\n"
		. '        Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"' . "\n"
		. '        Location="' . esc_attr( $slo_url ) . '" />' . "\n"
		. '  </md:SPSSODescriptor>' . "\n"
		. '</md:EntityDescriptor>';
}
?>

<div class="oasso-service-provider">

	<!-- ================================================================
	     SP Metadata
	     ================================================================ -->

	<h2><?php esc_html_e( 'SP Metadata', 'open-access-sso' ); ?></h2>
	<p class="description">
		<?php esc_html_e( 'These are this site\'s Service Provider details. Give them to your Identity Provider when configuring the SAML trust relationship. The ACS URL receives SAML responses, and the SLO URL handles Single Logout.', 'open-access-sso' ); ?>
	</p>

	<table class="form-table">
		<tr>
			<th scope="row">
				<label for="sp_entity_id"><?php esc_html_e( 'Entity ID (Audience URI)', 'open-access-sso' ); ?></label>
			</th>
			<td>
				<div class="oasso-copy-field">
					<input type="text" id="sp_entity_id" class="regular-text" value="<?php echo esc_attr( $entity_id ); ?>" readonly>
					<button type="button" class="button oasso-copy-btn" data-target="sp_entity_id">
						<?php esc_html_e( 'Copy', 'open-access-sso' ); ?>
					</button>
				</div>
			</td>
		</tr>
		<tr>
			<th scope="row">
				<label for="sp_acs_url"><?php esc_html_e( 'ACS URL (Assertion Consumer Service)', 'open-access-sso' ); ?></label>
			</th>
			<td>
				<div class="oasso-copy-field">
					<input type="text" id="sp_acs_url" class="regular-text" value="<?php echo esc_attr( $acs_url ); ?>" readonly>
					<button type="button" class="button oasso-copy-btn" data-target="sp_acs_url">
						<?php esc_html_e( 'Copy', 'open-access-sso' ); ?>
					</button>
				</div>
			</td>
		</tr>
		<tr>
			<th scope="row">
				<label for="sp_slo_url"><?php esc_html_e( 'SLO URL (Single Logout)', 'open-access-sso' ); ?></label>
			</th>
			<td>
				<div class="oasso-copy-field">
					<input type="text" id="sp_slo_url" class="regular-text" value="<?php echo esc_attr( $slo_url ); ?>" readonly>
					<button type="button" class="button oasso-copy-btn" data-target="sp_slo_url">
						<?php esc_html_e( 'Copy', 'open-access-sso' ); ?>
					</button>
				</div>
			</td>
		</tr>
	</table>

	<?php if ( ! empty( $metadata_error ) ) : ?>
		<div class="notice notice-warning inline">
			<p><?php echo esc_html( $metadata_error ); ?></p>
		</div>
	<?php endif; ?>

	<h3><?php esc_html_e( 'Metadata XML', 'open-access-sso' ); ?></h3>
	<p>
		<label for="sp_metadata_xml"><?php esc_html_e( 'Copy this Service Provider metadata into your Identity Provider:', 'open-access-sso' ); ?></label>
	</p>
	<?php // rtrim(): saveXML() always ends with a newline, which the textarea shows (and the Copy button copies) as an empty last line. ?>
	<textarea id="sp_metadata_xml" class="large-text code" rows="16" readonly><?php echo esc_textarea( rtrim( $metadata_xml ) ); ?></textarea>
	<p>
		<button type="button" class="button oasso-copy-btn" data-target="sp_metadata_xml">
			<?php esc_html_e( 'Copy', 'open-access-sso' ); ?>
		</button>
	</p>

	<hr />

	<!-- ================================================================
	     SP Settings
	     ================================================================ -->

	<h2><?php esc_html_e( 'SP Settings', 'open-access-sso' ); ?></h2>

	<form method="post" action="<?php echo esc_url( admin_url( 'admin.php' ) ); ?>">
		<?php wp_nonce_field( 'oasso-save-settings' ); ?>
		<input type="hidden" name="oasso_action" value="save_settings" />
		<input type="hidden" name="oasso_form" value="sp" />

		<table class="form-table" role="presentation">
			<tr>
				<th scope="row">
					<label for="sp_certificate"><?php esc_html_e( 'SP Certificate (X.509)', 'open-access-sso' ); ?></label>
				</th>
				<td>
					<textarea id="sp_certificate" name="sp_certificate" rows="6" class="large-text code"><?php echo esc_textarea( oasso_get_setting( 'sp_certificate', '' ) ); ?></textarea>
					<p class="description">
						<?php esc_html_e( 'Paste this site\'s X.509 certificate in PEM format. It is published in the SP metadata above and used to sign outgoing requests. Required only if you sign AuthnRequests or your IdP encrypts assertions.', 'open-access-sso' ); ?>
					</p>
				</td>
			</tr>
			<tr>
				<th scope="row">
					<label for="sp_private_key"><?php esc_html_e( 'SP Private Key', 'open-access-sso' ); ?></label>
				</th>
				<td>
					<textarea id="sp_private_key" name="sp_private_key" rows="6" class="large-text code"><?php echo esc_textarea( oasso_get_setting( 'sp_private_key', '' ) ); ?></textarea>
					<p class="description">
						<?php esc_html_e( 'Paste the private key (PEM format) that matches the SP certificate above. It signs AuthnRequests and decrypts encrypted assertions. The key is encrypted at rest in the database; never share it with anyone, including your IdP.', 'open-access-sso' ); ?>
					</p>
				</td>
			</tr>
			<tr>
				<th scope="row">
					<label for="sp_encryption_certificate"><?php esc_html_e( 'SP Encryption Certificate (X.509)', 'open-access-sso' ); ?></label>
				</th>
				<td>
					<textarea id="sp_encryption_certificate" name="sp_encryption_certificate" rows="6" class="large-text code"><?php echo esc_textarea( oasso_get_setting( 'sp_encryption_certificate', '' ) ); ?></textarea>
					<p class="description">
						<?php esc_html_e( 'Optional. Paste a separate X.509 certificate (PEM format) dedicated to decrypting encrypted assertions. Leave blank to reuse the signing certificate above for both signing and encryption. Set this only if your IdP requires distinct signing and encryption certificates.', 'open-access-sso' ); ?>
					</p>
				</td>
			</tr>
			<tr>
				<th scope="row">
					<label for="sp_encryption_private_key"><?php esc_html_e( 'SP Encryption Private Key', 'open-access-sso' ); ?></label>
				</th>
				<td>
					<textarea id="sp_encryption_private_key" name="sp_encryption_private_key" rows="6" class="large-text code"><?php echo esc_textarea( oasso_get_setting( 'sp_encryption_private_key', '' ) ); ?></textarea>
					<p class="description">
						<?php esc_html_e( 'Optional. The private key (PEM format) matching the encryption certificate above. Required only when a separate encryption certificate is set. Like the signing key, it is encrypted at rest in the database.', 'open-access-sso' ); ?>
					</p>
				</td>
			</tr>
			<tr>
				<th scope="row"><?php esc_html_e( 'Sign Outgoing Requests', 'open-access-sso' ); ?></th>
				<td>
					<label>
						<input type="checkbox" name="sign_authn_requests" value="1" <?php checked( oasso_get_setting( 'sign_authn_requests', false ) ); ?> />
						<?php esc_html_e( 'Sign outgoing SAML requests', 'open-access-sso' ); ?>
					</label>
					<p class="description">
						<?php esc_html_e( 'When enabled, outgoing AuthnRequests and LogoutRequests are signed with the SP private key. This requires the SP certificate and private key above to be set, and your IdP must be configured to expect signed requests.', 'open-access-sso' ); ?>
					</p>
				</td>
			</tr>
			<tr>
				<th scope="row"><?php esc_html_e( 'Require Audience Restriction', 'open-access-sso' ); ?></th>
				<td>
					<label>
						<input type="checkbox" name="require_audience" value="1" <?php checked( oasso_get_setting( 'require_audience', true ) ); ?> />
						<?php esc_html_e( 'Reject SAML assertions that do not restrict their audience to this Service Provider', 'open-access-sso' ); ?>
					</label>
					<p class="description">
						<?php esc_html_e( 'Recommended. An assertion without an AudienceRestriction could have been issued for a different application. Leave enabled unless your IdP genuinely omits the audience and SSO fails with an audience error.', 'open-access-sso' ); ?>
					</p>
				</td>
			</tr>
			<tr>
				<th scope="row"><?php esc_html_e( 'Require Assertion Expiry', 'open-access-sso' ); ?></th>
				<td>
					<label>
						<input type="checkbox" name="require_assertion_expiry" value="1" <?php checked( oasso_get_setting( 'require_assertion_expiry', true ) ); ?> />
						<?php esc_html_e( 'Reject SAML assertions that carry no expiry boundary (no NotOnOrAfter)', 'open-access-sso' ); ?>
					</label>
					<p class="description">
						<?php esc_html_e( 'Recommended. An assertion that carries no NotOnOrAfter at all cannot be time-limited, so this requires the IdP to send an expiry timestamp; the validity window itself is then enforced by the usual NotOnOrAfter and one-time-use replay checks. Leave enabled unless your IdP genuinely omits both and SSO fails with an expiry error.', 'open-access-sso' ); ?>
					</p>
				</td>
			</tr>
			<tr>
				<th scope="row">
					<label for="assertion_max_age"><?php esc_html_e( 'Maximum Assertion Age', 'open-access-sso' ); ?></label>
				</th>
				<td>
					<input type="number" id="assertion_max_age" name="assertion_max_age" value="<?php echo esc_attr( oasso_get_setting( 'assertion_max_age', 600 ) ); ?>" min="0" max="604800" class="small-text" />
					<?php esc_html_e( 'seconds', 'open-access-sso' ); ?>
					<p class="description">
						<?php esc_html_e( 'Reject assertions that are already older than this when they arrive. Recommended. A conforming identity provider delivers an assertion within seconds, so the default of 600 never fires in normal use; it limits how long a captured assertion stays usable if your IdP issues long-lived assertions. Your clock skew tolerance is added on top. Set to 0 to disable.', 'open-access-sso' ); ?>
					</p>
				</td>
			</tr>
			<tr>
				<th scope="row">
					<label for="assertion_max_lifetime"><?php esc_html_e( 'Maximum Assertion Lifetime', 'open-access-sso' ); ?></label>
				</th>
				<td>
					<input type="number" id="assertion_max_lifetime" name="assertion_max_lifetime" value="<?php echo esc_attr( oasso_get_setting( 'assertion_max_lifetime', 86400 ) ); ?>" min="0" max="31536000" class="small-text" />
					<?php esc_html_e( 'seconds', 'open-access-sso' ); ?>
					<p class="description">
						<?php esc_html_e( 'Reject assertions that declare more validity than this, measured from the identity provider\'s IssueInstant. Recommended. Identity providers typically issue assertions valid for 5 to 60 minutes, so the default of 86400 (24 hours) leaves ample room while refusing an assertion minted to last for years. Set to 0 to disable.', 'open-access-sso' ); ?>
					</p>
				</td>
			</tr>
			<tr>
				<th scope="row"><?php esc_html_e( 'Require a Signed Response Before Decrypting', 'open-access-sso' ); ?></th>
				<td>
					<label>
						<input type="checkbox" name="require_signed_response_for_encrypted" value="1" <?php checked( oasso_get_setting( 'require_signed_response_for_encrypted', false ) ); ?> />
						<?php esc_html_e( 'Refuse to decrypt an encrypted assertion unless the SAML Response itself carries a verified signature', 'open-access-sso' ); ?>
					</label>
					<p class="description">
						<?php esc_html_e( 'Off by default, because many identity providers sign only the assertion and not the response — with those, enabling this breaks every login. When your identity provider does sign the response (Okta, Entra ID and Auth0 can be configured to), enabling this removes the need to decrypt before verifying, which is the strongest available protection for the encrypted login path. Check your identity provider first, then enable and test a login.', 'open-access-sso' ); ?>
					</p>
				</td>
			</tr>
			<tr>
				<th scope="row">
					<label for="saml_failure_min_ms"><?php esc_html_e( 'Minimum Duration of a Failed Login', 'open-access-sso' ); ?></label>
				</th>
				<td>
					<input type="number" id="saml_failure_min_ms" name="saml_failure_min_ms" value="<?php echo esc_attr( oasso_get_setting( 'saml_failure_min_ms', 0 ) ); ?>" min="0" max="5000" step="50" class="small-text" />
					<?php esc_html_e( 'milliseconds', 'open-access-sso' ); ?>
					<p class="description">
						<?php esc_html_e( 'Make every failed SSO sign-in attempt that actually submitted a response take at least this long. Failures already return one identical message, but they still differ in how quickly they return, and that difference alone can leak information about an encrypted assertion. A value of 400 covers the difference on a typical site; measure your own by timing a few failed logins, and set this just above the slowest. Each such failed attempt holds a PHP worker for this long, so leave it at 0 if your host is tightly limited on workers. A bare hit on the callback URL with no response attached is not covered — there is nothing to hold up.', 'open-access-sso' ); ?>
					</p>
				</td>
			</tr>
		</table>

		<?php submit_button( __( 'Save Settings', 'open-access-sso' ) ); ?>
	</form>

</div>
