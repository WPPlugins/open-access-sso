<?php
/**
 * SSO Identity section on the WordPress user profile screen.
 *
 * Rendered by Account_Linker::render_profile_section(), which has already
 * confirmed the viewer holds `manage_options`.
 *
 * Expects: $user (WP_User), $linked_name_id, $linked_idp, $candidates,
 * $idp_configs.
 *
 * @package OpenAccessSSO
 * @since   2.5.0
 */

// Prevent direct access.
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound -- View partials are include()d inside Admin render methods; their variables are method-scoped locals, not globals.
?>
<h2 id="oasso-sso-identity"><?php esc_html_e( 'SSO Identity', 'open-access-sso' ); ?></h2>

<p class="description">
	<?php esc_html_e( 'Single sign-on recognises a returning user by the NameID their Identity Provider asserts. Users created before SSO — and every administrator, which email-linking never adopts — must be linked here once.', 'open-access-sso' ); ?>
	<?php if ( is_multisite() ) : ?>
		<br /><?php esc_html_e( 'This linkage is network-wide: it applies to this user on every site in the network.', 'open-access-sso' ); ?>
	<?php endif; ?>
</p>

<?php wp_nonce_field( 'oasso-link-identity', 'oasso_link_nonce' ); ?>

<table class="form-table" role="presentation">
	<tr>
		<th scope="row"><?php esc_html_e( 'Status', 'open-access-sso' ); ?></th>
		<td>
			<?php if ( '' === $linked_name_id ) : ?>
				<strong><?php esc_html_e( 'Not linked', 'open-access-sso' ); ?></strong>
			<?php else : ?>
				<strong><?php esc_html_e( 'Linked', 'open-access-sso' ); ?></strong><br />
				<?php esc_html_e( 'Identity Provider:', 'open-access-sso' ); ?>
				<code><?php echo esc_html( $linked_idp ); ?></code><br />
				<?php esc_html_e( 'NameID:', 'open-access-sso' ); ?>
				<code><?php echo esc_html( $linked_name_id ); ?></code>
			<?php endif; ?>
		</td>
	</tr>

	<tr>
		<th scope="row">
			<?php echo '' === $linked_name_id
				? esc_html__( 'Link an identity', 'open-access-sso' )
				: esc_html__( 'Change the linked identity', 'open-access-sso' ); ?>
		</th>
		<td>
			<?php if ( ! empty( $candidates ) ) : ?>
				<p><?php esc_html_e( 'Recent sign-in attempts that matched no WordPress account:', 'open-access-sso' ); ?></p>
				<?php foreach ( $candidates as $index => $candidate ) : ?>
					<p>
						<label>
							<input
								type="radio"
								name="oasso_link_choice"
								class="oasso-link-choice"
								value="<?php echo esc_attr( (string) $index ); ?>"
								data-name-id="<?php echo esc_attr( $candidate['name_id'] ); ?>"
								data-idp="<?php echo esc_attr( $candidate['idp_slug'] ); ?>"
							/>
							<code><?php echo esc_html( $candidate['name_id'] ); ?></code>
							&mdash; <?php echo esc_html( $candidate['idp_slug'] ); ?>
							<?php if ( '' !== $candidate['email'] ) : ?>
								&mdash; <?php echo esc_html( $candidate['email'] ); ?>
							<?php endif; ?>
							<span class="description">
								<?php
								printf(
									/* translators: %s: human-readable time difference, e.g. "5 mins". */
									esc_html__( '%s ago', 'open-access-sso' ),
									esc_html( human_time_diff( (int) $candidate['last_seen'] ) )
								);
								?>
							</span>
						</label>
					</p>
				<?php endforeach; ?>
			<?php else : ?>
				<p class="description">
					<?php esc_html_e( 'No unmatched sign-in attempts have been recorded. Ask the user to attempt an SSO sign-in, then reload this page — their identity will be listed here.', 'open-access-sso' ); ?>
				</p>
			<?php endif; ?>

			<p>
				<label for="oasso_link_idp"><?php esc_html_e( 'Identity Provider', 'open-access-sso' ); ?></label><br />
				<select name="oasso_link_idp" id="oasso_link_idp">
					<?php foreach ( $idp_configs as $slug => $config ) : ?>
						<option value="<?php echo esc_attr( $slug ); ?>" <?php selected( $slug, $linked_idp ); ?>>
							<?php echo esc_html( ! empty( $config['name'] ) ? $config['name'] : $slug ); ?>
						</option>
					<?php endforeach; ?>
				</select>
			</p>

			<p>
				<label for="oasso_link_name_id"><?php esc_html_e( 'NameID', 'open-access-sso' ); ?></label><br />
				<input
					type="text"
					name="oasso_link_name_id"
					id="oasso_link_name_id"
					class="regular-text"
					value=""
					autocomplete="off"
				/>
			</p>

			<p>
				<button type="submit" name="oasso_link_action" value="link" class="button">
					<?php esc_html_e( 'Link this account', 'open-access-sso' ); ?>
				</button>
				<?php if ( '' !== $linked_name_id ) : ?>
					<button type="submit" name="oasso_link_action" value="unlink" class="button">
						<?php esc_html_e( 'Unlink', 'open-access-sso' ); ?>
					</button>
				<?php endif; ?>
			</p>

			<p class="description">
				<?php esc_html_e( 'If another user already holds the identity you submit, it is moved to this account. Both changes are recorded in the audit log.', 'open-access-sso' ); ?>
			</p>
		</td>
	</tr>
</table>

<script>
// Selecting a captured attempt fills the fields below it, so an opaque NameID
// never has to be transcribed by hand.
document.querySelectorAll( '.oasso-link-choice' ).forEach( function ( radio ) {
	radio.addEventListener( 'change', function () {
		var nameField = document.getElementById( 'oasso_link_name_id' );
		var idpField  = document.getElementById( 'oasso_link_idp' );
		if ( nameField ) {
			nameField.value = radio.dataset.nameId || '';
		}
		if ( idpField ) {
			idpField.value = radio.dataset.idp || '';
		}
	} );
} );
</script>
