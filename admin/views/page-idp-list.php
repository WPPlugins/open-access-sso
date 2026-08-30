<?php
/**
 * IdP list view — table of all configured Identity Providers.
 *
 * Includes per-IdP "Test" action buttons and inline expandable
 * test result rows.
 *
 * @package OpenAccessSSO
 * @since   1.0.0
 *
 * @var array $idp_list     Associative array of [ slug => config ] for all IdPs.
 * @var array $test_results Associative array of [ slug => result ] from user meta.
 */

// Prevent direct access.
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound -- View partials are include()d inside Admin render methods; their variables are method-scoped locals, not globals.

if ( ! current_user_can( 'manage_options' ) ) {
	return;
}

$add_url = admin_url( 'admin.php?page=open-access-sso&tab=idp&action=add' );

// phpcs:ignore WordPress.Security.NonceVerification.Recommended
$auto_expand_slug = isset( $_GET['test_result'] ) ? sanitize_key( $_GET['test_result'] ) : '';
?>

<div class="oasso-idp-list">

	<p class="description">
		<?php esc_html_e( 'Identity Providers your site accepts logins from. Add an IdP by importing its metadata (XML upload, URL fetch, or manual entry), then use Test Connection to verify the round trip before enabling it for real logins. Only enabled IdPs can be used to log in or appear in the login selector.', 'open-access-sso' ); ?>
	</p>

	<p>
		<a href="<?php echo esc_url( $add_url ); ?>" class="button button-primary">
			<?php esc_html_e( 'Add New IdP', 'open-access-sso' ); ?>
		</a>
	</p>

	<?php if ( empty( $idp_list ) ) : ?>

		<div class="oasso-empty-state">
			<p><?php esc_html_e( 'No Identity Providers have been configured yet.', 'open-access-sso' ); ?></p>
			<p>
				<a href="<?php echo esc_url( $add_url ); ?>">
					<?php esc_html_e( 'Add your first IdP to get started.', 'open-access-sso' ); ?>
				</a>
			</p>
		</div>

	<?php else : ?>

		<table class="widefat striped oasso-idp-table">
			<thead>
				<tr>
					<th><?php esc_html_e( 'Name', 'open-access-sso' ); ?></th>
					<th><?php esc_html_e( 'Entity ID / OIDC Issuer URL', 'open-access-sso' ); ?></th>
					<th><?php esc_html_e( 'Protocol', 'open-access-sso' ); ?></th>
					<th><?php esc_html_e( 'Status', 'open-access-sso' ); ?></th>
					<th><?php esc_html_e( 'Actions', 'open-access-sso' ); ?></th>
				</tr>
			</thead>
			<tbody>
				<?php foreach ( $idp_list as $slug => $config ) :
					$has_result    = ! empty( $test_results[ $slug ] ) && is_array( $test_results[ $slug ] );
					$is_open       = $has_result && $slug === $auto_expand_slug;
					$oasso_is_saml = 'saml' === ( $config['protocol'] ?? 'saml' );
				?>
					<tr class="oasso-idp-row" id="oasso-idp-row-<?php echo esc_attr( $slug ); ?>">
						<td>
							<strong>
								<a href="<?php echo esc_url( admin_url( 'admin.php?page=open-access-sso&tab=idp&action=edit&idp=' . rawurlencode( $slug ) ) ); ?>">
									<?php echo esc_html( ! empty( $config['name'] ) ? $config['name'] : $slug ); ?>
								</a>
							</strong>
						</td>
						<td>
							<?php
							// This column covers both protocols: a SAML IdP has
							// entity_id, an OIDC IdP has no entity_id at all (it
							// identifies itself with oidc.issuer instead), so
							// reading entity_id unconditionally always rendered
							// an empty cell for OIDC rows. An empty cell must
							// mean "not configured", not "not applicable to this
							// protocol" — so a genuinely unset value (either
							// protocol, e.g. a half-imported IdP) renders an
							// explicit em dash rather than nothing.
							$oasso_identifier = $oasso_is_saml
								? (string) ( $config['entity_id'] ?? '' )
								: (string) ( $config['oidc']['issuer'] ?? '' );
							?>
							<code><?php echo '' !== $oasso_identifier ? esc_html( $oasso_identifier ) : '&mdash;'; ?></code>
						</td>
						<td>
							<?php echo esc_html( strtoupper( $config['protocol'] ?? 'saml' ) ); ?>
						</td>
						<td>
							<?php if ( ! empty( $config['enabled'] ) ) : ?>
								<span class="oasso-badge oasso-badge-enabled"><?php esc_html_e( 'Enabled', 'open-access-sso' ); ?></span>
							<?php else : ?>
								<span class="oasso-badge oasso-badge-disabled"><?php esc_html_e( 'Disabled', 'open-access-sso' ); ?></span>
							<?php endif; ?>
						</td>
						<td class="oasso-idp-actions">
							<?php if ( $has_result ) : ?>
								<button type="button"
									class="button button-small oasso-toggle-result"
									data-target="oasso-result-<?php echo esc_attr( $slug ); ?>"
									aria-expanded="<?php echo $is_open ? 'true' : 'false'; ?>">
									<?php esc_html_e( 'Test Results', 'open-access-sso' ); ?>
								</button>
							<?php elseif ( ! empty( $config['enabled'] ) ) : ?>
								<a href="<?php echo esc_url( wp_nonce_url( site_url( '/?oasso_test=1&idp=' . rawurlencode( $slug ) ), 'oasso-test-initiate' ) ); ?>"
									class="button button-small">
									<?php esc_html_e( 'Test Connection', 'open-access-sso' ); ?>
								</a>
							<?php endif; ?>
							<a href="<?php echo esc_url( admin_url( 'admin.php?page=open-access-sso&tab=idp&action=edit&idp=' . rawurlencode( $slug ) ) ); ?>"
								class="button button-small">
								<?php esc_html_e( 'Edit', 'open-access-sso' ); ?>
							</a>
							<?php
							$delete_url = wp_nonce_url(
								admin_url( 'admin.php?page=open-access-sso&tab=idp&oasso_action=delete_idp&idp=' . rawurlencode( $slug ) ),
								'oasso-delete-idp-' . $slug
							);
							?>
							<a href="<?php echo esc_url( $delete_url ); ?>"
								class="button button-small button-link-delete oasso-confirm-delete"
								data-confirm="
								<?php
								echo esc_attr(
									sprintf(
									/* translators: %s: IdP name */
										__( 'Are you sure you want to delete the IdP "%s"? This cannot be undone.', 'open-access-sso' ),
										! empty( $config['name'] ) ? $config['name'] : $slug
									)
								);
								?>
								">
								<?php esc_html_e( 'Delete', 'open-access-sso' ); ?>
							</a>
						</td>
					</tr>

					<?php if ( $has_result ) :
						$result         = $test_results[ $slug ];
						$name_id        = $result['name_id'] ?? '';
						$name_id_format = $result['name_id_format'] ?? '';
						$session_index  = $result['session_index'] ?? '';
						$attributes     = $result['attributes'] ?? array();
						$timestamp      = $result['timestamp'] ?? 0;
					?>
					<tr class="oasso-result-row <?php echo $is_open ? 'oasso-result-open' : ''; ?>"
						id="oasso-result-<?php echo esc_attr( $slug ); ?>"
						<?php echo $is_open ? '' : 'style="display:none;"'; ?>>
						<td colspan="5">
							<div class="oasso-result-detail">
								<div class="oasso-result-header">
									<strong><?php esc_html_e( 'Test Results', 'open-access-sso' ); ?></strong>
									<?php if ( $timestamp > 0 ) : ?>
										<span class="oasso-result-time">
											<?php
											printf(
												/* translators: %s: date/time string */
												esc_html__( 'Received: %s', 'open-access-sso' ),
												esc_html( wp_date( 'Y-m-d H:i:s', $timestamp ) )
											);
											?>
										</span>
									<?php endif; ?>
								</div>
								<p class="description">
									<?php esc_html_e( 'The identity and attributes this IdP returned on the last test login. Use these values to build your attribute and role-mapping rules. This is diagnostic only — no account was created or modified.', 'open-access-sso' ); ?>
								</p>

								<table class="widefat striped oasso-result-table">
									<tbody>
										<tr>
											<th scope="row"><?php esc_html_e( 'NameID', 'open-access-sso' ); ?></th>
											<td><code><?php echo esc_html( $name_id ); ?></code></td>
										</tr>
										<tr>
											<th scope="row"><?php esc_html_e( 'NameID Format', 'open-access-sso' ); ?></th>
											<td><code><?php echo esc_html( $name_id_format ); ?></code></td>
										</tr>
										<?php if ( ! empty( $session_index ) ) : ?>
										<tr>
											<th scope="row"><?php esc_html_e( 'Session Index', 'open-access-sso' ); ?></th>
											<td><code><?php echo esc_html( $session_index ); ?></code></td>
										</tr>
										<?php endif; ?>
									</tbody>
								</table>

								<?php if ( ! empty( $attributes ) ) : ?>
									<h4>
										<?php
										// $oasso_is_saml is computed once per row, above the
										// row's <tr> — passed through rather than re-derived
										// here so this heading can never disagree with the
										// column label below it, which reads the same variable
										// via the shared oasso_attr_mapping_column_label()
										// helper (also used by the Attribute Mapping screen).
										echo $oasso_is_saml
											? esc_html__( 'SAML Attributes', 'open-access-sso' )
											: esc_html__( 'Claims', 'open-access-sso' );
										?>
									</h4>
									<table class="widefat striped oasso-result-table">
										<thead>
											<tr>
												<th><?php echo esc_html( oasso_attr_mapping_column_label( $oasso_is_saml ? 'saml' : 'oidc' ) ); ?></th>
												<th><?php esc_html_e( 'Value(s)', 'open-access-sso' ); ?></th>
											</tr>
										</thead>
										<tbody>
											<?php foreach ( $attributes as $attr_name => $attr_value ) : ?>
												<tr>
													<td><code><?php echo esc_html( $attr_name ); ?></code></td>
													<td>
														<?php
														if ( is_array( $attr_value ) ) {
															echo esc_html( implode( ', ', $attr_value ) );
														} else {
															echo esc_html( $attr_value );
														}
														?>
													</td>
												</tr>
											<?php endforeach; ?>
										</tbody>
									</table>
								<?php endif; ?>

								<div class="oasso-result-actions">
									<?php
									$json_id = 'oasso-json-' . esc_attr( $slug );
									?>
									<button type="button" class="button oasso-copy-text-btn"
										data-copy-text="<?php
											echo esc_attr(
												wp_json_encode(
													array(
														'name_id'        => $name_id,
														'name_id_format' => $name_id_format,
														'session_index'  => $session_index,
														'attributes'     => $attributes,
													),
													JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES
												)
											);
										?>">
										<?php esc_html_e( 'Copy as JSON', 'open-access-sso' ); ?>
									</button>

									<a href="<?php echo esc_url( wp_nonce_url( site_url( '/?oasso_test=1&idp=' . rawurlencode( $slug ) ), 'oasso-test-initiate' ) ); ?>"
										class="button">
										<?php esc_html_e( 'Test Again', 'open-access-sso' ); ?>
									</a>

									<form method="post" action="<?php echo esc_url( admin_url( 'admin.php' ) ); ?>" style="display:inline;">
										<?php wp_nonce_field( 'oasso-dismiss-test-result' ); ?>
										<input type="hidden" name="oasso_action" value="dismiss_test_result" />
										<input type="hidden" name="idp_slug" value="<?php echo esc_attr( $slug ); ?>" />
										<button type="submit" class="button button-link-delete">
											<?php esc_html_e( 'Dismiss', 'open-access-sso' ); ?>
										</button>
									</form>
								</div>
							</div>
						</td>
					</tr>
					<?php endif; ?>

				<?php endforeach; ?>
			</tbody>
		</table>

	<?php endif; ?>

</div>
