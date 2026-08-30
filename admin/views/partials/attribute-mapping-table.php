<?php
/**
 * Shared Attribute Mapping Table Partial.
 *
 * Renders the attribute mapping table rows (thead + tbody) used by both
 * the standalone Attribute Mapping page and the inline IdP Edit section.
 *
 * The underlying rule shape (the `saml_attr` key in each mapping rule) is
 * unchanged for OIDC — Attribute_Mapper reads the same rules regardless of
 * protocol, mapping a claim name where it would map a SAML attribute name.
 * Only the copy in this view differs, and only because the including file
 * tells it to: this partial never infers the protocol on its own (from
 * $oasso_known_attrs contents, an IdP slug pattern, or any other proxy),
 * because a partial that guesses context is exactly how protocol-specific
 * copy silently goes stale for the protocol nobody was thinking about.
 *
 * Expected variables (must be set before including this partial):
 *
 * @var array  $oasso_mapping_rules  Array of existing mapping rule arrays.
 * @var array  $oasso_known_attrs    Array of known attribute/claim names from test results.
 * @var bool   $oasso_has_known      Whether known attributes are available.
 * @var array  $oasso_wp_fields      Associative array of WP field key => label.
 * @var string $oasso_protocol       'saml' or 'oidc' — which protocol this IdP uses. Optional; defaults to 'saml' if unset, matching every other view in this plugin.
 *
 * @package OpenAccessSSO
 * @since   1.4.0
 * @since   3.0.0 Added $oasso_protocol, so the "SAML Attribute" column
 *                header (and the custom-value placeholder) can read
 *                correctly for an OIDC provider's claims too.
 */

// Prevent direct access.
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound -- View partials are include()d inside Admin render methods; their variables are method-scoped locals, not globals.

$oasso_protocol = $oasso_protocol ?? 'saml';

// The label/placeholder logic itself lives in includes/helpers.php
// (oasso_attr_mapping_column_label() / oasso_attr_mapping_custom_placeholder())
// so it is unit-testable without rendering this markup.
$oasso_attr_col_label          = oasso_attr_mapping_column_label( $oasso_protocol );
$oasso_custom_attr_placeholder = oasso_attr_mapping_custom_placeholder( $oasso_protocol );
?>
<table class="widefat striped oasso-mapping-table" id="oasso-mapping-table">
	<thead>
		<tr>
			<th style="width: 40%;"><?php echo esc_html( $oasso_attr_col_label ); ?></th>
			<th style="width: 30%;"><?php esc_html_e( 'WordPress Field', 'open-access-sso' ); ?></th>
			<th style="width: 20%;" class="oasso-meta-key-col"><?php esc_html_e( 'Meta Key', 'open-access-sso' ); ?></th>
			<th style="width: 10%;"><?php esc_html_e( 'Actions', 'open-access-sso' ); ?></th>
		</tr>
	</thead>
	<tbody id="oasso-mapping-rows">
		<?php if ( ! empty( $oasso_mapping_rules ) ) : ?>
			<?php foreach ( $oasso_mapping_rules as $index => $rule ) : ?>
				<?php
				$saml_attr = isset( $rule['saml_attr'] ) ? $rule['saml_attr'] : '';
				$wp_field  = isset( $rule['wp_field'] ) ? $rule['wp_field'] : '';
				$is_meta   = ( 0 === strpos( $wp_field, 'meta:' ) );
				$meta_key  = $is_meta ? substr( $wp_field, 5 ) : '';
				$field_val = $is_meta ? 'custom_meta' : $wp_field;
				$is_known  = $oasso_has_known && in_array( $saml_attr, $oasso_known_attrs, true );
				$is_custom = $oasso_has_known && ! $is_known && '' !== $saml_attr;
				?>
				<tr class="oasso-mapping-row">
					<td>
						<input type="hidden" name="oasso_rules[<?php echo (int) $index; ?>][saml_attr]" class="oasso-attr-value" value="<?php echo esc_attr( $saml_attr ); ?>" />
						<?php if ( $oasso_has_known ) : ?>
							<select class="oasso-attr-select" data-action="toggle-custom-attr">
								<option value=""><?php esc_html_e( '-- Select Attribute --', 'open-access-sso' ); ?></option>
								<?php foreach ( $oasso_known_attrs as $attr ) : ?>
									<option value="<?php echo esc_attr( $attr ); ?>" <?php selected( $is_known && $saml_attr === $attr ); ?>>
										<?php echo esc_html( $attr ); ?>
									</option>
								<?php endforeach; ?>
								<option value="__custom__" <?php selected( $is_custom ); ?>><?php esc_html_e( 'Custom...', 'open-access-sso' ); ?></option>
							</select>
							<input type="text"
								class="regular-text oasso-custom-attr"
								value="<?php echo esc_attr( $is_custom ? $saml_attr : '' ); ?>"
								placeholder="<?php esc_attr_e( 'Enter attribute name', 'open-access-sso' ); ?>"
								style="<?php echo $is_custom ? 'margin-top:4px;' : 'display:none;'; ?>" />
						<?php else : ?>
							<input type="text"
								class="regular-text oasso-custom-attr-only"
								value="<?php echo esc_attr( $saml_attr ); ?>"
								placeholder="<?php echo esc_attr( $oasso_custom_attr_placeholder ); ?>"
								data-action="sync-hidden" />
						<?php endif; ?>
					</td>
					<td>
						<select name="oasso_rules[<?php echo (int) $index; ?>][wp_field]"
								class="oasso-wp-field-select"
								data-action="toggle-meta-key">
							<option value=""><?php esc_html_e( '-- Select --', 'open-access-sso' ); ?></option>
							<?php foreach ( $oasso_wp_fields as $field_key => $field_label ) : ?>
								<option value="<?php echo esc_attr( $field_key ); ?>" <?php selected( $field_val, $field_key ); ?>>
									<?php echo esc_html( $field_label ); ?>
								</option>
							<?php endforeach; ?>
						</select>
					</td>
					<td>
						<input type="text"
								name="oasso_rules[<?php echo (int) $index; ?>][meta_key]"
								value="<?php echo esc_attr( $meta_key ); ?>"
								class="regular-text oasso-meta-key-input"
								placeholder="<?php esc_attr_e( 'e.g. department', 'open-access-sso' ); ?>"
								style="<?php echo $is_meta ? '' : 'display:none;'; ?>" />
					</td>
					<td>
						<button type="button" class="button oasso-remove-row" data-action="remove-row">
							<?php esc_html_e( 'Remove', 'open-access-sso' ); ?>
						</button>
					</td>
				</tr>
			<?php endforeach; ?>
		<?php endif; ?>
	</tbody>
</table>

<p>
	<button type="button" class="button button-secondary" id="oasso-add-row">
		<?php esc_html_e( '+ Add Row', 'open-access-sso' ); ?>
	</button>
</p>
