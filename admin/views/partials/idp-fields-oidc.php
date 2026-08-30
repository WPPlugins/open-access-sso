<?php
/**
 * OIDC provider fields for the IdP edit screen.
 *
 * Included from page-idp-edit.php, which owns the surrounding <table>,
 * the oasso-save-idp nonce and the capability check. Relies on variables
 * already set up by the including file: $config, $is_edit, $idp_slug.
 *
 * @package OpenAccessSSO
 * @since   3.0.0
 */

// Prevent direct access.
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound -- View partials are include()d inside Admin render methods; their variables are method-scoped locals, not globals.

$oasso_oidc = wp_parse_args(
	( isset( $config['oidc'] ) && is_array( $config['oidc'] ) ) ? $config['oidc'] : array(),
	\OpenAccessSSO\IdP_Config::OIDC_DEFAULTS
);
?>

<tr>
	<th scope="row"><label for="oidc_issuer"><?php esc_html_e( 'Issuer URL', 'open-access-sso' ); ?></label></th>
	<td>
		<input type="url" class="regular-text" id="oidc_issuer" name="oidc_issuer"
			value="<?php echo esc_attr( $oasso_oidc['issuer'] ); ?>" required="required" />
		<p class="description">
			<?php esc_html_e( 'For example https://login.example.com. Must match the issuer the provider advertises, exactly.', 'open-access-sso' ); ?>
		</p>
		<?php if ( $is_edit ) : ?>
			<p>
				<?php
				// This button posts the same <form> as "Update IdP" — there
				// is no nested <form> here — distinguished from the default
				// save by naming its own oasso_action field: whichever
				// submit control is actually clicked is what ends up in
				// $_POST (the hidden oasso_action=save_idp field earlier in
				// the form is simply overridden). A nonce, unlike that
				// action field, is checked against one specific action
				// string, so it cannot be overridden the same way — it
				// needs a field name of its own, verified by
				// Admin::handle_oidc_discovery() via
				// check_admin_referer( 'oasso-oidc-discover', 'oasso_discover_nonce' ).
				wp_nonce_field( 'oasso-oidc-discover', 'oasso_discover_nonce' );
				?>
				<button type="submit" name="oasso_action" value="oidc_discover" class="button">
					<?php esc_html_e( 'Fetch from discovery', 'open-access-sso' ); ?>
				</button>
				<span class="description">
					<?php esc_html_e( 'Reads /.well-known/openid-configuration and fills in the endpoints below. This is the connectivity check for an OIDC provider — it proves DNS, TLS, reachability and issuer match without signing you in through it.', 'open-access-sso' ); ?>
				</span>
			</p>
		<?php endif; ?>
	</td>
</tr>

<tr>
	<th scope="row"><label for="oidc_client_id"><?php esc_html_e( 'Client ID', 'open-access-sso' ); ?></label></th>
	<td><input type="text" class="regular-text" id="oidc_client_id" name="oidc_client_id"
		value="<?php echo esc_attr( $oasso_oidc['client_id'] ); ?>" /></td>
</tr>

<tr>
	<th scope="row"><label for="oidc_client_secret"><?php esc_html_e( 'Client secret', 'open-access-sso' ); ?></label></th>
	<td>
		<?php
		// The stored secret is NEVER rendered, not even masked — a masked
		// value still reaches the browser in the page source. Blank means
		// "leave unchanged"; Admin::handle_save_idp() re-reads the stored
		// value when this field posts empty, because IdP_Config::save()
		// merges the `oidc` block shallowly (wp_parse_args) and would
		// otherwise erase the secret on every unrelated edit.
		?>
		<input type="password" class="regular-text" id="oidc_client_secret" name="oidc_client_secret"
			value="" autocomplete="new-password" />
		<p class="description">
			<?php
			echo esc_html(
				'' !== $oasso_oidc['client_secret']
					? __( 'A secret is stored. Leave this blank to keep it, or enter a new one to replace it.', 'open-access-sso' )
					: __( 'No secret is stored yet.', 'open-access-sso' )
			);
			?>
		</p>
	</td>
</tr>

<tr>
	<th scope="row"><label for="oidc_client_auth"><?php esc_html_e( 'Client authentication', 'open-access-sso' ); ?></label></th>
	<td>
		<select id="oidc_client_auth" name="oidc_client_auth">
			<?php
			$oasso_auth_labels = array(
				'client_secret_basic' => __( 'Client secret (HTTP Basic)', 'open-access-sso' ),
				'client_secret_post'  => __( 'Client secret (request body)', 'open-access-sso' ),
				'none'                => __( 'None (public client, PKCE only)', 'open-access-sso' ),
			);

			foreach ( \OpenAccessSSO\IdP_Config::VALID_CLIENT_AUTH as $oasso_method ) :
				?>
				<option value="<?php echo esc_attr( $oasso_method ); ?>"
					<?php selected( $oasso_oidc['client_auth'], $oasso_method ); ?>>
					<?php echo esc_html( $oasso_auth_labels[ $oasso_method ] ?? $oasso_method ); ?>
				</option>
			<?php endforeach; ?>
		</select>
	</td>
</tr>

<tr>
	<th scope="row"><label for="oidc_scopes"><?php esc_html_e( 'Scopes', 'open-access-sso' ); ?></label></th>
	<td>
		<input type="text" class="regular-text" id="oidc_scopes" name="oidc_scopes"
			value="<?php echo esc_attr( $oasso_oidc['scopes'] ); ?>" />
		<p class="description"><?php esc_html_e( 'Space separated. "openid" is always included.', 'open-access-sso' ); ?></p>
	</td>
</tr>

<?php
$oasso_endpoints = array(
	'authorization_endpoint' => __( 'Authorization endpoint', 'open-access-sso' ),
	'token_endpoint'         => __( 'Token endpoint', 'open-access-sso' ),
	'userinfo_endpoint'      => __( 'UserInfo endpoint', 'open-access-sso' ),
	'jwks_uri'               => __( 'JWKS URI', 'open-access-sso' ),
	'end_session_endpoint'   => __( 'End-session endpoint', 'open-access-sso' ),
);

foreach ( $oasso_endpoints as $oasso_key => $oasso_label ) :
	?>
	<tr>
		<th scope="row"><label for="oidc_<?php echo esc_attr( $oasso_key ); ?>"><?php echo esc_html( $oasso_label ); ?></label></th>
		<td><input type="url" class="regular-text code" id="oidc_<?php echo esc_attr( $oasso_key ); ?>"
			name="oidc_<?php echo esc_attr( $oasso_key ); ?>"
			value="<?php echo esc_attr( $oasso_oidc[ $oasso_key ] ); ?>" /></td>
	</tr>
<?php endforeach; ?>

<tr>
	<th scope="row"><label for="oidc_alg"><?php esc_html_e( 'ID token signature algorithm', 'open-access-sso' ); ?></label></th>
	<td>
		<select id="oidc_alg" name="oidc_id_token_signed_response_alg">
			<option value=""><?php esc_html_e( 'Any supported algorithm', 'open-access-sso' ); ?></option>
			<?php foreach ( \OpenAccessSSO\OIDC_Token::ALLOWED_ALGORITHMS as $oasso_alg ) : ?>
				<option value="<?php echo esc_attr( $oasso_alg ); ?>"
					<?php selected( $oasso_oidc['id_token_signed_response_alg'], $oasso_alg ); ?>>
					<?php echo esc_html( $oasso_alg ); ?>
				</option>
			<?php endforeach; ?>
		</select>
		<p class="description"><?php esc_html_e( 'Pin this if your provider always signs with one algorithm.', 'open-access-sso' ); ?></p>
	</td>
</tr>

<tr>
	<th scope="row"><label for="oidc_nameid_claim"><?php esc_html_e( 'Subject claim', 'open-access-sso' ); ?></label></th>
	<td>
		<input type="text" class="regular-text" id="oidc_nameid_claim" name="oidc_nameid_claim"
			value="<?php echo esc_attr( $oasso_oidc['nameid_claim'] ); ?>" />
		<p class="description"><?php esc_html_e( 'The claim identifying the user. "sub" unless your provider says otherwise.', 'open-access-sso' ); ?></p>
	</td>
</tr>

<tr>
	<th scope="row"><?php esc_html_e( 'UserInfo', 'open-access-sso' ); ?></th>
	<td>
		<label>
			<input type="checkbox" name="oidc_fetch_userinfo" value="1"
				<?php checked( (bool) $oasso_oidc['fetch_userinfo'] ); ?> />
			<?php esc_html_e( 'Fetch the UserInfo endpoint after sign-in', 'open-access-sso' ); ?>
		</label>
		<p class="description">
			<?php esc_html_e( 'Usually required for group-based role mapping — many providers send groups only here. If no UserInfo endpoint is configured (e.g. before discovery has run), the fetch is skipped and role mapping may be incomplete. Once an endpoint is set, a fetch that fails refuses sign-in rather than granting incomplete permissions.', 'open-access-sso' ); ?>
		</p>

		<p>
			<label for="oidc_claim_source_priority"><?php esc_html_e( 'When claims conflict, prefer:', 'open-access-sso' ); ?></label>
			<select id="oidc_claim_source_priority" name="oidc_claim_source_priority">
				<option value="userinfo" <?php selected( $oasso_oidc['claim_source_priority'], 'userinfo' ); ?>>
					<?php esc_html_e( 'UserInfo', 'open-access-sso' ); ?>
				</option>
				<option value="id_token" <?php selected( $oasso_oidc['claim_source_priority'], 'id_token' ); ?>>
					<?php esc_html_e( 'ID token', 'open-access-sso' ); ?>
				</option>
			</select>
		</p>
	</td>
</tr>

<tr>
	<th scope="row"><?php esc_html_e( 'Register these at your provider', 'open-access-sso' ); ?></th>
	<td>
		<?php
		// Reuses the copy-to-clipboard behaviour initCopyButtons() already
		// wires up for every `.oasso-copy-btn` (admin/assets/js/oasso-admin.js).
		// That handler reads the button's `data-target` attribute and looks
		// the field up by ID with document.getElementById() — it does NOT
		// assume the button is adjacent to its input in the DOM — so each
		// button here must carry data-target pointing at its input's id.
		//
		// get_redirect_uri() takes no slug: the callback URL is the same
		// for every OIDC provider on this site, so it is worth showing even
		// before this IdP is first saved — many providers require it at
		// client-registration time, before they ever issue a client_id.
		$oasso_redirect_uri = \OpenAccessSSO\OIDC_RP::get_redirect_uri();
		?>
		<p>
			<label for="oidc_redirect_uri_display"><?php esc_html_e( 'Redirect URI', 'open-access-sso' ); ?></label><br />
			<input type="text" class="large-text code" id="oidc_redirect_uri_display" readonly="readonly"
				value="<?php echo esc_attr( $oasso_redirect_uri ); ?>" />
			<button type="button" class="button oasso-copy-btn" data-target="oidc_redirect_uri_display">
				<?php esc_html_e( 'Copy', 'open-access-sso' ); ?>
			</button>
		</p>
		<p>
			<label for="oidc_post_logout_uri_display"><?php esc_html_e( 'Post-logout redirect URI', 'open-access-sso' ); ?></label><br />
			<input type="text" class="large-text code" id="oidc_post_logout_uri_display" readonly="readonly"
				value="<?php echo esc_attr( home_url( '/' ) ); ?>" />
			<button type="button" class="button oasso-copy-btn" data-target="oidc_post_logout_uri_display">
				<?php esc_html_e( 'Copy', 'open-access-sso' ); ?>
			</button>
		</p>
	</td>
</tr>
