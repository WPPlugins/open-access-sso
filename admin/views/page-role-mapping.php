<?php
/**
 * Role Mapping configuration view.
 *
 * Admin page for managing per-IdP role mapping rules, default role,
 * deny-unmapped, and preserve-roles settings. Attribute/claim dropdowns
 * are populated from Test Connection results when available, for either
 * protocol.
 *
 * @package OpenAccessSSO
 * @since   1.0.0
 * @since   3.0.0 Protocol-aware: reads the selected IdP's own `protocol`
 *                (computed once into $oasso_protocol below) rather than
 *                always saying "SAML Attribute" — OIDC's Test Connection
 *                now populates the same dropdowns with claim names.
 */

// Prevent direct access.
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound -- View partials are include()d inside Admin render methods; their variables are method-scoped locals, not globals.

if ( ! current_user_can( 'manage_options' ) ) {
	return;
}

// Get available IdPs.
$idp_list = oasso_get_idp_list();

// Determine the currently selected IdP.
// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Reading a display-only selector parameter.
$selected_idp = isset( $_GET['idp'] ) ? sanitize_key( $_GET['idp'] ) : '';

if ( empty( $selected_idp ) && ! empty( $idp_list ) ) {
	$selected_idp = $idp_list[0];
}

// Which protocol the selected IdP uses — computed once, here, and passed
// through explicitly to every place below that needs to choose between
// "SAML Attribute" and "Claim" wording, rather than letting each of those
// spots re-derive it (or worse, guess it from $known_attrs below).
$oasso_selected_config = ! empty( $selected_idp ) ? oasso_get_idp_config( $selected_idp ) : null;
$oasso_protocol        = is_array( $oasso_selected_config ) ? (string) ( $oasso_selected_config['protocol'] ?? 'saml' ) : 'saml';
$oasso_is_oidc         = 'oidc' === $oasso_protocol;
$oasso_attr_term       = oasso_attr_mapping_column_label( $oasso_protocol ); // 'Claim' or 'SAML Attribute'.

// Load settings for the selected IdP.
$rules          = array();
$default_role   = '';
$deny_unmapped  = false;
$preserve_roles = false;

if ( ! empty( $selected_idp ) ) {
	$rules          = get_option( 'oasso_role_rules_' . $selected_idp, array() );
	$default_role   = get_option( 'oasso_role_default_' . $selected_idp, '' );
	$deny_unmapped  = (bool) get_option( 'oasso_role_deny_unmapped_' . $selected_idp, false );
	$preserve_roles = (bool) get_option( 'oasso_role_preserve_' . $selected_idp, false );

	if ( ! is_array( $rules ) ) {
		$rules = array();
	}

	usort(
		$rules,
		function ( $a, $b ) {
			$pa = isset( $a['priority'] ) ? (int) $a['priority'] : 999;
			$pb = isset( $b['priority'] ) ? (int) $b['priority'] : 999;
			return $pa - $pb;
		}
	);
}

// Get all WordPress roles for dropdowns.
$oasso_wp_roles = wp_roles()->get_names();
$wp_default    = get_option( 'default_role', 'subscriber' );

// Load known SAML attributes from test results.
$known_attrs  = array();
$test_results = get_user_meta( get_current_user_id(), 'oasso_test_results', true );
if ( is_array( $test_results ) && ! empty( $selected_idp ) && isset( $test_results[ $selected_idp ] ) ) {
	$result = $test_results[ $selected_idp ];
	if ( ! empty( $result['attributes'] ) && is_array( $result['attributes'] ) ) {
		$known_attrs = array_keys( $result['attributes'] );
	}
	// Add NameID as a mappable attribute.
	array_unshift( $known_attrs, 'NameID' );
}
$has_known_attrs = ! empty( $known_attrs );

$page_url = admin_url( 'admin.php?page=open-access-sso&tab=role-map' );
?>

<div class="oasso-role-mapping">

	<h2><?php esc_html_e( 'Role Mapping', 'open-access-sso' ); ?></h2>

	<p class="description">
		<?php
		if ( $oasso_is_oidc ) {
			esc_html_e( 'Configure rules to automatically assign WordPress roles based on claim values received from your OpenID Connect provider — including claims that only arrive via the UserInfo response, such as group membership.', 'open-access-sso' );
		} else {
			esc_html_e( 'Configure rules to automatically assign WordPress roles based on SAML attribute values received from your Identity Provider.', 'open-access-sso' );
		}
		?>
	</p>

	<?php
	oasso_render_module_disabled_notice(
		'role_mapping',
		__( 'The rules, default role and other settings below are saved but not applied when users sign in.', 'open-access-sso' )
	);
	?>

	<?php if ( empty( $idp_list ) ) : ?>
		<div class="notice notice-warning inline">
			<p>
				<?php
				printf(
					/* translators: %s: URL to the IdP configuration page. */
					esc_html__( 'No Identity Providers configured. Please %s first.', 'open-access-sso' ),
					'<a href="' . esc_url( admin_url( 'admin.php?page=open-access-sso&tab=idp' ) ) . '">' . esc_html__( 'add an IdP', 'open-access-sso' ) . '</a>'
				);
				?>
			</p>
		</div>
		<?php return; ?>
	<?php endif; ?>

	<!-- IdP Selector -->
	<form method="get" action="<?php echo esc_url( admin_url( 'admin.php' ) ); ?>">
		<input type="hidden" name="page" value="open-access-sso">
		<input type="hidden" name="tab" value="role-map">

		<table class="form-table">
			<tr>
				<th scope="row">
					<label for="oasso-idp-selector"><?php esc_html_e( 'Identity Provider', 'open-access-sso' ); ?></label>
				</th>
				<td>
					<select name="idp" id="oasso-idp-selector" onchange="this.form.submit();">
						<?php
						foreach ( $idp_list as $slug ) :
							$idp_config = oasso_get_idp_config( $slug );
							$idp_name   = is_array( $idp_config ) && ! empty( $idp_config['name'] ) ? $idp_config['name'] : $slug;
							?>
							<option value="<?php echo esc_attr( $slug ); ?>" <?php selected( $selected_idp, $slug ); ?>>
								<?php echo esc_html( $idp_name ); ?>
							</option>
						<?php endforeach; ?>
					</select>
					<?php if ( ! $has_known_attrs ) : ?>
						<p class="description">
							<?php
							if ( $oasso_is_oidc ) {
								esc_html_e( 'No test results found for this IdP. Run a Test Connection to populate claim dropdowns, or enter claim names manually.', 'open-access-sso' );
							} else {
								esc_html_e( 'No test results found for this IdP. Run a test connection to populate attribute dropdowns, or enter attribute names manually.', 'open-access-sso' );
							}
							?>
						</p>
					<?php endif; ?>
				</td>
			</tr>
		</table>
	</form>

	<?php if ( empty( $selected_idp ) ) : ?>
		<?php return; ?>
	<?php endif; ?>

	<hr>

	<!-- Role Mapping Settings & Rules Form -->
	<form method="post" action="<?php echo esc_url( admin_url( 'admin.php' ) ); ?>" id="oasso-role-mapping-form">
		<?php wp_nonce_field( 'oasso-save-role-rules' ); ?>
		<input type="hidden" name="oasso_action" value="save_role_rules">
		<input type="hidden" name="idp_slug" value="<?php echo esc_attr( $selected_idp ); ?>">

		<!-- Settings Section -->
		<h3><?php esc_html_e( 'Settings', 'open-access-sso' ); ?></h3>

		<table class="form-table">
			<tr>
				<th scope="row">
					<label for="oasso-default-role"><?php esc_html_e( 'Default Role', 'open-access-sso' ); ?></label>
				</th>
				<td>
					<select name="oasso_default_role" id="oasso-default-role">
						<option value="">
						<?php
							/* translators: %s: WordPress default role name. */
							printf( esc_html__( 'WordPress default (%s)', 'open-access-sso' ), esc_html( $oasso_wp_roles[ $wp_default ] ?? $wp_default ) );
						?>
						</option>
						<?php foreach ( $oasso_wp_roles as $role_slug => $role_name ) : ?>
							<option value="<?php echo esc_attr( $role_slug ); ?>" <?php selected( $default_role, $role_slug ); ?>>
								<?php echo esc_html( $role_name ); ?>
							</option>
						<?php endforeach; ?>
					</select>
					<p class="description">
						<?php esc_html_e( 'Role assigned when no mapping rule matches. Leave unset to use the site-wide WordPress default role. This fallback does not apply when "Deny login" below is enabled.', 'open-access-sso' ); ?>
					</p>
				</td>
			</tr>
			<tr>
				<th scope="row"><?php esc_html_e( 'Unmapped Users', 'open-access-sso' ); ?></th>
				<td>
					<label for="oasso-deny-unmapped">
						<input type="checkbox" name="oasso_deny_unmapped" id="oasso-deny-unmapped" value="1" <?php checked( $deny_unmapped ); ?>>
						<?php esc_html_e( 'Deny login if no role mapping rule matches', 'open-access-sso' ); ?>
					</label>
					<p class="description">
						<?php
						if ( $oasso_is_oidc ) {
							esc_html_e( 'When enabled, users whose claims do not match any rule will be logged out and shown an error. The default role fallback is bypassed.', 'open-access-sso' );
						} else {
							esc_html_e( 'When enabled, users whose SAML attributes do not match any rule will be logged out and shown an error. The default role fallback is bypassed.', 'open-access-sso' );
						}
						?>
					</p>
				</td>
			</tr>
			<tr>
				<th scope="row"><?php esc_html_e( 'Existing Roles', 'open-access-sso' ); ?></th>
				<td>
					<label for="oasso-preserve-roles">
						<input type="checkbox" name="oasso_preserve_roles" id="oasso-preserve-roles" value="1" <?php checked( $preserve_roles ); ?>>
						<?php esc_html_e( 'Preserve existing user roles (merge instead of overwrite)', 'open-access-sso' ); ?>
					</label>
					<p class="description">
						<?php esc_html_e( 'When enabled, resolved roles are added to the user without removing any existing roles. When disabled, all current roles are replaced on each login.', 'open-access-sso' ); ?>
					</p>
				</td>
			</tr>
		</table>

		<!-- Rules Section -->
		<h3><?php esc_html_e( 'Mapping Rules', 'open-access-sso' ); ?></h3>

		<p class="description">
			<?php esc_html_e( 'Rules are evaluated in priority order (lowest number first). Every matching rule contributes its WordPress role, so a user can receive several roles at once. If no rule matches, the default role above is applied (unless "Deny login" is enabled).', 'open-access-sso' ); ?>
		</p>
		<p class="description">
			<?php esc_html_e( 'For safety, SSO cannot grant administrator-level roles unless "Allow privileged roles" is enabled on the General Settings tab. While that option is off, any rule (or default role) that resolves to such a role is downgraded to a non-privileged role at login.', 'open-access-sso' ); ?>
		</p>

		<table class="widefat striped oasso-rules-table" id="oasso-rules-table">
			<thead>
				<tr>
					<th class="oasso-col-priority"><?php esc_html_e( '#', 'open-access-sso' ); ?></th>
					<th class="oasso-col-attr"><?php echo esc_html( $oasso_attr_term ); ?></th>
					<th class="oasso-col-match-type"><?php esc_html_e( 'Match Type', 'open-access-sso' ); ?></th>
					<th class="oasso-col-match-value"><?php esc_html_e( 'Match Value', 'open-access-sso' ); ?></th>
					<th class="oasso-col-role"><?php esc_html_e( 'WordPress Role', 'open-access-sso' ); ?></th>
					<th class="oasso-col-actions"><?php esc_html_e( 'Actions', 'open-access-sso' ); ?></th>
				</tr>
			</thead>
			<tbody id="oasso-rules-body">
				<?php if ( ! empty( $rules ) ) : ?>
					<?php
					foreach ( $rules as $index => $rule ) :
						$r_attr       = isset( $rule['saml_attr'] ) ? $rule['saml_attr'] : '';
						$r_match_type = isset( $rule['match_type'] ) ? $rule['match_type'] : 'exact';
						$r_match_val  = isset( $rule['match_value'] ) ? $rule['match_value'] : '';
						$r_wp_role    = isset( $rule['wp_role'] ) ? $rule['wp_role'] : '';
						$r_priority   = isset( $rule['priority'] ) ? (int) $rule['priority'] : ( $index + 1 );
						$is_known     = $has_known_attrs && in_array( $r_attr, $known_attrs, true );
						$is_custom    = $has_known_attrs && ! $is_known && '' !== $r_attr;
						?>
						<tr class="oasso-rule-row">
							<td>
								<input type="number" name="oasso_rules[<?php echo (int) $index; ?>][priority]" value="<?php echo esc_attr( $r_priority ); ?>" min="1" step="1" class="small-text" aria-label="<?php esc_attr_e( 'Priority', 'open-access-sso' ); ?>">
							</td>
							<td>
								<input type="hidden" name="oasso_rules[<?php echo (int) $index; ?>][saml_attr]" class="oasso-attr-value" value="<?php echo esc_attr( $r_attr ); ?>" />
								<?php if ( $has_known_attrs ) : ?>
									<select class="oasso-attr-select" data-action="toggle-custom-attr" aria-label="<?php echo esc_attr( $oasso_attr_term ); ?>">
										<option value=""><?php esc_html_e( '-- Select Attribute --', 'open-access-sso' ); ?></option>
										<?php foreach ( $known_attrs as $attr ) : ?>
											<option value="<?php echo esc_attr( $attr ); ?>" <?php selected( $is_known && $r_attr === $attr ); ?>>
												<?php echo esc_html( $attr ); ?>
											</option>
										<?php endforeach; ?>
										<option value="__custom__" <?php selected( $is_custom ); ?>><?php esc_html_e( 'Custom...', 'open-access-sso' ); ?></option>
									</select>
									<input type="text"
										class="regular-text oasso-custom-attr"
										value="<?php echo esc_attr( $is_custom ? $r_attr : '' ); ?>"
										placeholder="<?php echo esc_attr( $oasso_is_oidc ? __( 'Enter claim name', 'open-access-sso' ) : __( 'Enter attribute name', 'open-access-sso' ) ); ?>"
										style="<?php echo $is_custom ? 'margin-top:4px;' : 'display:none;'; ?>"
										aria-label="<?php echo esc_attr( $oasso_is_oidc ? __( 'Custom claim name', 'open-access-sso' ) : __( 'Custom attribute name', 'open-access-sso' ) ); ?>" />
								<?php else : ?>
									<input type="text"
										class="regular-text oasso-custom-attr-only"
										value="<?php echo esc_attr( $r_attr ); ?>"
										placeholder="<?php esc_attr_e( 'e.g. groups', 'open-access-sso' ); ?>"
										data-action="sync-hidden"
										aria-label="<?php echo esc_attr( $oasso_attr_term ); ?>" />
								<?php endif; ?>
							</td>
							<td>
								<select name="oasso_rules[<?php echo (int) $index; ?>][match_type]" aria-label="<?php esc_attr_e( 'Match Type', 'open-access-sso' ); ?>">
									<option value="exact" <?php selected( $r_match_type, 'exact' ); ?>><?php esc_html_e( 'Exact', 'open-access-sso' ); ?></option>
									<option value="contains" <?php selected( $r_match_type, 'contains' ); ?>><?php esc_html_e( 'Contains', 'open-access-sso' ); ?></option>
									<option value="regex" <?php selected( $r_match_type, 'regex' ); ?>><?php esc_html_e( 'Regex', 'open-access-sso' ); ?></option>
								</select>
							</td>
							<td>
								<input type="text" name="oasso_rules[<?php echo (int) $index; ?>][match_value]" value="<?php echo esc_attr( $r_match_val ); ?>" class="regular-text" placeholder="<?php esc_attr_e( 'e.g. admin', 'open-access-sso' ); ?>" aria-label="<?php esc_attr_e( 'Match Value', 'open-access-sso' ); ?>">
							</td>
							<td>
								<select name="oasso_rules[<?php echo (int) $index; ?>][wp_role]" aria-label="<?php esc_attr_e( 'WordPress Role', 'open-access-sso' ); ?>">
									<option value=""><?php esc_html_e( '-- Select Role --', 'open-access-sso' ); ?></option>
									<?php foreach ( $oasso_wp_roles as $role_slug => $role_name ) : ?>
										<option value="<?php echo esc_attr( $role_slug ); ?>" <?php selected( $r_wp_role, $role_slug ); ?>>
											<?php echo esc_html( $role_name ); ?>
										</option>
									<?php endforeach; ?>
								</select>
							</td>
							<td>
								<button type="button" class="button oasso-remove-rule" aria-label="<?php esc_attr_e( 'Remove rule', 'open-access-sso' ); ?>">&times;</button>
							</td>
						</tr>
					<?php endforeach; ?>
				<?php endif; ?>
			</tbody>
		</table>

		<p>
			<button type="button" class="button" id="oasso-add-rule">
				<?php esc_html_e( 'Add Rule', 'open-access-sso' ); ?>
			</button>
		</p>

		<?php submit_button( __( 'Save Role Mapping', 'open-access-sso' ), 'primary', 'submit', true ); ?>
	</form>

	<!-- Help Section -->
	<div class="oasso-section">
		<h3><?php esc_html_e( 'Match Type Reference', 'open-access-sso' ); ?></h3>

		<table class="widefat striped">
			<thead>
				<tr>
					<th><?php esc_html_e( 'Match Type', 'open-access-sso' ); ?></th>
					<th><?php esc_html_e( 'Description', 'open-access-sso' ); ?></th>
					<th><?php esc_html_e( 'Example', 'open-access-sso' ); ?></th>
				</tr>
			</thead>
			<tbody>
				<tr>
					<td><strong><?php esc_html_e( 'Exact', 'open-access-sso' ); ?></strong></td>
					<td>
						<?php
						if ( $oasso_is_oidc ) {
							esc_html_e( 'The claim value must exactly match the specified value (case-insensitive).', 'open-access-sso' );
						} else {
							esc_html_e( 'The SAML attribute value must exactly match the specified value (case-insensitive).', 'open-access-sso' );
						}
						?>
					</td>
					<td>
						<code><?php echo esc_html( $oasso_is_oidc ? __( 'Claim: groups | Value: Staff', 'open-access-sso' ) : __( 'Attribute: groups | Value: Staff', 'open-access-sso' ) ); ?></code><br>
						<?php esc_html_e( 'Matches "staff", "Staff", "STAFF" but not "Staff-IT".', 'open-access-sso' ); ?>
					</td>
				</tr>
				<tr>
					<td><strong><?php esc_html_e( 'Contains', 'open-access-sso' ); ?></strong></td>
					<td>
						<?php
						if ( $oasso_is_oidc ) {
							esc_html_e( 'The claim value must contain the specified string anywhere within it (case-insensitive).', 'open-access-sso' );
						} else {
							esc_html_e( 'The SAML attribute value must contain the specified string anywhere within it (case-insensitive).', 'open-access-sso' );
						}
						?>
					</td>
					<td>
						<code><?php echo esc_html( $oasso_is_oidc ? __( 'Claim: groups | Value: admin', 'open-access-sso' ) : __( 'Attribute: groups | Value: admin', 'open-access-sso' ) ); ?></code><br>
						<?php esc_html_e( 'Matches "admin", "SiteAdmin", "admin-team".', 'open-access-sso' ); ?>
					</td>
				</tr>
				<tr>
					<td><strong><?php esc_html_e( 'Regex', 'open-access-sso' ); ?></strong></td>
					<td>
						<?php
						if ( $oasso_is_oidc ) {
							esc_html_e( 'The claim value is tested against a PCRE regular expression. Provide the full pattern including delimiters and any flags. Patterns that fail to compile are dropped when you save.', 'open-access-sso' );
						} else {
							esc_html_e( 'The SAML attribute value is tested against a PCRE regular expression. Provide the full pattern including delimiters and any flags. Patterns that fail to compile are dropped when you save.', 'open-access-sso' );
						}
						?>
					</td>
					<td>
						<code><?php echo esc_html( $oasso_is_oidc ? __( 'Claim: department | Value: /^(IT|Engineering)$/i', 'open-access-sso' ) : __( 'Attribute: department | Value: /^(IT|Engineering)$/i', 'open-access-sso' ) ); ?></code><br>
						<?php esc_html_e( 'Matches "IT" or "Engineering" (case-insensitive, exact).', 'open-access-sso' ); ?>
					</td>
				</tr>
			</tbody>
		</table>

		<p class="description">
			<?php
			if ( $oasso_is_oidc ) {
				esc_html_e( 'If a claim is multi-valued (e.g. a user belongs to multiple groups), each value is tested individually. A rule matches if any single value passes.', 'open-access-sso' );
			} else {
				esc_html_e( 'If a SAML attribute is multi-valued (e.g. a user belongs to multiple groups), each value is tested individually. A rule matches if any single value passes.', 'open-access-sso' );
			}
			?>
		</p>
	</div>

</div><!-- .oasso-role-mapping -->

<?php
// Build HTML for dropdown options to pass to JS.
$role_opts_html = '<option value="">' . esc_html__( '-- Select Role --', 'open-access-sso' ) . '</option>';
foreach ( $oasso_wp_roles as $role_slug => $role_name ) {
	$role_opts_html .= '<option value="' . esc_attr( $role_slug ) . '">' . esc_html( $role_name ) . '</option>';
}

$attr_opts_html = '<option value="">' . esc_js( __( '-- Select Attribute --', 'open-access-sso' ) ) . '</option>';
foreach ( $known_attrs as $attr ) {
	$attr_opts_html .= '<option value="' . esc_attr( $attr ) . '">' . esc_html( $attr ) . '</option>';
}
$attr_opts_html .= '<option value="__custom__">' . esc_js( __( 'Custom...', 'open-access-sso' ) ) . '</option>';
?>
<?php ob_start(); ?>
window.oassoRoleMapConfig = {
	ruleIndex:       <?php echo (int) ( ! empty( $rules ) ? count( $rules ) : 0 ); ?>,
	hasKnown:        <?php echo ! empty( $known_attrs ) ? 'true' : 'false'; ?>,
	attrOptionsHtml: <?php echo wp_json_encode( $attr_opts_html ); ?>,
	roleOptionsHtml: <?php echo wp_json_encode( $role_opts_html ); ?>,
	i18n: {
		enterAttr:       <?php echo wp_json_encode( esc_attr__( 'Enter attribute name', 'open-access-sso' ) ); ?>,
		attrPlaceholder: <?php echo wp_json_encode( esc_attr__( 'e.g. groups', 'open-access-sso' ) ); ?>,
		matchValue:      <?php echo wp_json_encode( esc_attr__( 'e.g. admin', 'open-access-sso' ) ); ?>,
		removeRule:      <?php echo wp_json_encode( esc_attr__( 'Remove rule', 'open-access-sso' ) ); ?>,
		exact:           <?php echo wp_json_encode( __( 'Exact', 'open-access-sso' ) ); ?>,
		contains:        <?php echo wp_json_encode( __( 'Contains', 'open-access-sso' ) ); ?>,
		regex:           <?php echo wp_json_encode( __( 'Regex', 'open-access-sso' ) ); ?>
	}
};
<?php wp_add_inline_script( 'oasso-admin', ob_get_clean(), 'before' ); ?>
