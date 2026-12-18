<?php
/**
 * WooCommerce Integration configuration view.
 *
 * Admin page for managing per-IdP attribute/claim to WooCommerce
 * customer field mappings.
 *
 * @package OpenAccessSSO
 * @since   1.0.0
 * @since   3.0.0 Protocol-aware: reads the selected IdP's own `protocol`
 *                (computed into $oasso_protocol below) rather than always
 *                saying "SAML Attribute" — OIDC's Test Connection now
 *                populates the same dropdowns with claim names.
 */

// Prevent direct access.
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound -- View partials are include()d inside Admin render methods; their variables are method-scoped locals, not globals.

if ( ! current_user_can( 'manage_options' ) ) {
	return;
}

// Check if WooCommerce is active.
$woo_active = class_exists( 'WooCommerce' );

if ( ! $woo_active ) : ?>
	<div class="oasso-woocommerce">
		<h2><?php esc_html_e( 'WooCommerce Integration', 'open-access-sso' ); ?></h2>
		<div class="notice notice-error inline">
			<p>
				<?php esc_html_e( 'WooCommerce is not installed or activated. Please install and activate WooCommerce to use this feature.', 'open-access-sso' ); ?>
			</p>
		</div>
	</div>
	<?php
	return;
endif;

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
// "SAML Attribute" and "Claim" wording, matching the pattern used by
// page-role-mapping.php and the attribute-mapping-table.php partial.
$oasso_selected_config = ! empty( $selected_idp ) ? oasso_get_idp_config( $selected_idp ) : null;
$oasso_protocol        = is_array( $oasso_selected_config ) ? (string) ( $oasso_selected_config['protocol'] ?? 'saml' ) : 'saml';
$oasso_is_oidc         = 'oidc' === $oasso_protocol;
$oasso_attr_term       = oasso_attr_mapping_column_label( $oasso_protocol ); // 'Claim' or 'SAML Attribute'.

// Load mappings for the selected IdP.
$mappings = array();

if ( ! empty( $selected_idp ) ) {
	$mappings = get_option( 'oasso_woo_map_' . $selected_idp, array() );

	if ( ! is_array( $mappings ) ) {
		$mappings = array();
	}
}

// Load known SAML attributes from test results.
$woo_known_attrs  = array();
$woo_test_results = get_user_meta( get_current_user_id(), 'oasso_test_results', true );
if ( is_array( $woo_test_results ) && ! empty( $selected_idp ) && isset( $woo_test_results[ $selected_idp ] ) ) {
	$woo_tr = $woo_test_results[ $selected_idp ];
	if ( ! empty( $woo_tr['attributes'] ) && is_array( $woo_tr['attributes'] ) ) {
		$woo_known_attrs = array_keys( $woo_tr['attributes'] );
	}
}
$has_woo_attrs = ! empty( $woo_known_attrs );

// Get WooCommerce field labels for dropdowns.
$woo_field_labels = \OpenAccessSSO\Woo_Bridge::get_field_labels();

// Split field labels by category for the new column layout.
$billing_fields = array(
	'billing_first_name'  => __( 'First Name', 'open-access-sso' ),
	'billing_last_name'   => __( 'Last Name', 'open-access-sso' ),
	'billing_email'       => __( 'Email', 'open-access-sso' ),
	'billing_phone'       => __( 'Phone', 'open-access-sso' ),
	'billing_company'     => __( 'Company', 'open-access-sso' ),
	'billing_address_1'   => __( 'Address 1', 'open-access-sso' ),
	'billing_address_2'   => __( 'Address 2', 'open-access-sso' ),
	'billing_city'        => __( 'City', 'open-access-sso' ),
	'billing_state'       => __( 'State', 'open-access-sso' ),
	'billing_postcode'    => __( 'Postcode', 'open-access-sso' ),
	'billing_country'     => __( 'Country', 'open-access-sso' ),
);

$shipping_fields = array(
	'shipping_first_name' => __( 'First Name', 'open-access-sso' ),
	'shipping_last_name'  => __( 'Last Name', 'open-access-sso' ),
	'shipping_company'    => __( 'Company', 'open-access-sso' ),
	'shipping_address_1'  => __( 'Address 1', 'open-access-sso' ),
	'shipping_address_2'  => __( 'Address 2', 'open-access-sso' ),
	'shipping_city'       => __( 'City', 'open-access-sso' ),
	'shipping_state'      => __( 'State', 'open-access-sso' ),
	'shipping_postcode'   => __( 'Postcode', 'open-access-sso' ),
	'shipping_country'    => __( 'Country', 'open-access-sso' ),
);

$page_url = admin_url( 'admin.php?page=open-access-sso&tab=woocommerce' );
?>

<div class="oasso-woocommerce">

	<h2><?php esc_html_e( 'WooCommerce Integration', 'open-access-sso' ); ?></h2>

	<p class="description">
		<?php
		if ( $oasso_is_oidc ) {
			esc_html_e( 'Map claims from your OpenID Connect provider to WooCommerce customer billing and shipping fields. Mapped values are updated automatically on each SSO login.', 'open-access-sso' );
		} else {
			esc_html_e( 'Map SAML attributes from your Identity Provider to WooCommerce customer billing and shipping fields. Mapped values are updated automatically on each SSO login.', 'open-access-sso' );
		}
		?>
	</p>

	<?php
	oasso_render_module_disabled_notice(
		'woocommerce',
		__( 'The field mappings below are saved but not applied when users sign in.', 'open-access-sso' )
	);
	?>

	<?php if ( empty( $idp_list ) ) : ?>
		<div class="notice notice-warning inline">
			<p>
				<?php
				printf(
					/* translators: %s: link to the IdP configuration page. */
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
		<input type="hidden" name="tab" value="woocommerce">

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
				</td>
			</tr>
		</table>
	</form>

	<?php if ( empty( $selected_idp ) ) : ?>
		<?php return; ?>
	<?php endif; ?>

	<hr>

	<!-- WooCommerce Field Mapping Form -->
	<form method="post" action="<?php echo esc_url( admin_url( 'admin.php' ) ); ?>" id="oasso-woo-map-form">
		<?php wp_nonce_field( 'oasso-save-woo-map' ); ?>
		<input type="hidden" name="oasso_action" value="save_woo_map">
		<input type="hidden" name="idp_slug" value="<?php echo esc_attr( $selected_idp ); ?>">

		<h3><?php esc_html_e( 'Attribute Mapping', 'open-access-sso' ); ?></h3>

		<p class="description">
			<?php
			if ( $oasso_is_oidc ) {
				esc_html_e( 'For each row, enter the claim name returned by your provider and choose the billing field, shipping field, or both that it should populate. Rows with no field selected are ignored.', 'open-access-sso' );
			} else {
				esc_html_e( 'For each row, enter the SAML attribute name returned by your IdP and choose the billing field, shipping field, or both that it should populate. Rows with no field selected are ignored.', 'open-access-sso' );
			}
			?>
		</p>

		<table class="widefat striped oasso-woo-map-table" id="oasso-woo-map-table">
			<thead>
				<tr>
					<th class="oasso-col-attr"><?php echo esc_html( $oasso_attr_term ); ?></th>
					<th class="oasso-col-billing"><?php esc_html_e( 'Billing Field', 'open-access-sso' ); ?></th>
					<th class="oasso-col-shipping"><?php esc_html_e( 'Shipping Field', 'open-access-sso' ); ?></th>
					<th class="oasso-col-actions"><?php esc_html_e( 'Actions', 'open-access-sso' ); ?></th>
				</tr>
			</thead>
			<tbody id="oasso-woo-map-body">
				<?php
				foreach ( $mappings as $index => $mapping ) :
					$m_saml_attr     = isset( $mapping['saml_attr'] ) ? $mapping['saml_attr'] : '';
					$m_billing_field  = isset( $mapping['billing_field'] ) ? $mapping['billing_field'] : '';
					$m_shipping_field = isset( $mapping['shipping_field'] ) ? $mapping['shipping_field'] : '';

					// Backwards compatibility: migrate old woo_field format.
					if ( empty( $m_billing_field ) && empty( $m_shipping_field ) && ! empty( $mapping['woo_field'] ) ) {
						$old = $mapping['woo_field'];
						if ( 0 === strpos( $old, 'billing_' ) ) {
							$m_billing_field = $old;
						} elseif ( 0 === strpos( $old, 'shipping_' ) ) {
							$m_shipping_field = $old;
						}
					}

					$is_known_woo  = $has_woo_attrs && in_array( $m_saml_attr, $woo_known_attrs, true );
					$is_custom_woo = $has_woo_attrs && ! $is_known_woo && '' !== $m_saml_attr;
					?>
					<tr class="oasso-woo-map-row">
						<td>
							<input type="hidden" name="oasso_woo_map[<?php echo (int) $index; ?>][saml_attr]" class="oasso-woo-attr-value" value="<?php echo esc_attr( $m_saml_attr ); ?>">
							<?php if ( $has_woo_attrs ) : ?>
								<select class="oasso-woo-attr-select" onchange="oassoWooAttrChange(this);" aria-label="<?php echo esc_attr( $oasso_attr_term ); ?>">
									<option value=""><?php esc_html_e( '-- Select Attribute --', 'open-access-sso' ); ?></option>
									<?php foreach ( $woo_known_attrs as $wattr ) : ?>
										<option value="<?php echo esc_attr( $wattr ); ?>" <?php selected( $is_known_woo && $m_saml_attr === $wattr ); ?>><?php echo esc_html( $wattr ); ?></option>
									<?php endforeach; ?>
									<option value="__custom__" <?php selected( $is_custom_woo ); ?>><?php esc_html_e( 'Custom...', 'open-access-sso' ); ?></option>
								</select>
								<input type="text" class="regular-text oasso-woo-attr-custom" value="<?php echo esc_attr( $is_custom_woo ? $m_saml_attr : '' ); ?>" placeholder="<?php echo esc_attr( $oasso_is_oidc ? __( 'Enter claim name', 'open-access-sso' ) : __( 'Enter attribute name', 'open-access-sso' ) ); ?>" style="<?php echo $is_custom_woo ? 'margin-top:4px;' : 'display:none;'; ?>" oninput="this.closest('td').querySelector('.oasso-woo-attr-value').value=this.value;">
							<?php else : ?>
								<input type="text" class="regular-text" value="<?php echo esc_attr( $m_saml_attr ); ?>" placeholder="<?php esc_attr_e( 'e.g. BillingCity', 'open-access-sso' ); ?>" aria-label="<?php echo esc_attr( $oasso_attr_term ); ?>" oninput="this.previousElementSibling.value=this.value;">
							<?php endif; ?>
						</td>
						<td>
							<select name="oasso_woo_map[<?php echo (int) $index; ?>][billing_field]" aria-label="<?php esc_attr_e( 'Billing Field', 'open-access-sso' ); ?>">
								<option value=""><?php esc_html_e( '-- None --', 'open-access-sso' ); ?></option>
								<?php foreach ( $billing_fields as $field_key => $field_label ) : ?>
									<option value="<?php echo esc_attr( $field_key ); ?>" <?php selected( $m_billing_field, $field_key ); ?>>
										<?php echo esc_html( $field_label ); ?>
									</option>
								<?php endforeach; ?>
							</select>
						</td>
						<td>
							<select name="oasso_woo_map[<?php echo (int) $index; ?>][shipping_field]" aria-label="<?php esc_attr_e( 'Shipping Field', 'open-access-sso' ); ?>">
								<option value=""><?php esc_html_e( '-- None --', 'open-access-sso' ); ?></option>
								<?php foreach ( $shipping_fields as $field_key => $field_label ) : ?>
									<option value="<?php echo esc_attr( $field_key ); ?>" <?php selected( $m_shipping_field, $field_key ); ?>>
										<?php echo esc_html( $field_label ); ?>
									</option>
								<?php endforeach; ?>
							</select>
						</td>
						<td>
							<button type="button" class="button oasso-remove-woo-map" aria-label="<?php esc_attr_e( 'Remove mapping', 'open-access-sso' ); ?>">&times;</button>
						</td>
					</tr>
				<?php endforeach; ?>
			</tbody>
		</table>

		<p>
			<button type="button" class="button" id="oasso-add-woo-map">
				<?php esc_html_e( 'Add Mapping', 'open-access-sso' ); ?>
			</button>
		</p>

		<?php submit_button( __( 'Save WooCommerce Mapping', 'open-access-sso' ), 'primary', 'submit', true ); ?>
	</form>

	<!-- Help Section -->
	<div class="oasso-section">
		<h3><?php esc_html_e( 'Available WooCommerce Fields', 'open-access-sso' ); ?></h3>

		<p class="description">
			<?php
			if ( $oasso_is_oidc ) {
				esc_html_e( 'Each mapping row lets a single claim populate both a billing and a shipping field. The following fields are available:', 'open-access-sso' );
			} else {
				esc_html_e( 'Each mapping row lets a single SAML attribute populate both a billing and a shipping field. The following fields are available:', 'open-access-sso' );
			}
			?>
		</p>

		<table class="widefat striped">
			<thead>
				<tr>
					<th><?php esc_html_e( 'Category', 'open-access-sso' ); ?></th>
					<th><?php esc_html_e( 'Field Key', 'open-access-sso' ); ?></th>
					<th><?php esc_html_e( 'Description', 'open-access-sso' ); ?></th>
				</tr>
			</thead>
			<tbody>
				<tr>
					<td rowspan="11"><strong><?php esc_html_e( 'Billing', 'open-access-sso' ); ?></strong></td>
					<td><code>billing_first_name</code></td>
					<td><?php esc_html_e( 'Customer billing first name', 'open-access-sso' ); ?></td>
				</tr>
				<tr>
					<td><code>billing_last_name</code></td>
					<td><?php esc_html_e( 'Customer billing last name', 'open-access-sso' ); ?></td>
				</tr>
				<tr>
					<td><code>billing_email</code></td>
					<td><?php esc_html_e( 'Customer billing email address', 'open-access-sso' ); ?></td>
				</tr>
				<tr>
					<td><code>billing_phone</code></td>
					<td><?php esc_html_e( 'Customer billing phone number', 'open-access-sso' ); ?></td>
				</tr>
				<tr>
					<td><code>billing_company</code></td>
					<td><?php esc_html_e( 'Customer billing company name', 'open-access-sso' ); ?></td>
				</tr>
				<tr>
					<td><code>billing_address_1</code></td>
					<td><?php esc_html_e( 'Billing street address line 1', 'open-access-sso' ); ?></td>
				</tr>
				<tr>
					<td><code>billing_address_2</code></td>
					<td><?php esc_html_e( 'Billing street address line 2', 'open-access-sso' ); ?></td>
				</tr>
				<tr>
					<td><code>billing_city</code></td>
					<td><?php esc_html_e( 'Billing city', 'open-access-sso' ); ?></td>
				</tr>
				<tr>
					<td><code>billing_state</code></td>
					<td><?php esc_html_e( 'Billing state or province', 'open-access-sso' ); ?></td>
				</tr>
				<tr>
					<td><code>billing_postcode</code></td>
					<td><?php esc_html_e( 'Billing postal / ZIP code', 'open-access-sso' ); ?></td>
				</tr>
				<tr>
					<td><code>billing_country</code></td>
					<td><?php esc_html_e( 'Billing country (ISO 3166-1 alpha-2 code)', 'open-access-sso' ); ?></td>
				</tr>
				<tr>
					<td rowspan="9"><strong><?php esc_html_e( 'Shipping', 'open-access-sso' ); ?></strong></td>
					<td><code>shipping_first_name</code></td>
					<td><?php esc_html_e( 'Customer shipping first name', 'open-access-sso' ); ?></td>
				</tr>
				<tr>
					<td><code>shipping_last_name</code></td>
					<td><?php esc_html_e( 'Customer shipping last name', 'open-access-sso' ); ?></td>
				</tr>
				<tr>
					<td><code>shipping_company</code></td>
					<td><?php esc_html_e( 'Customer shipping company name', 'open-access-sso' ); ?></td>
				</tr>
				<tr>
					<td><code>shipping_address_1</code></td>
					<td><?php esc_html_e( 'Shipping street address line 1', 'open-access-sso' ); ?></td>
				</tr>
				<tr>
					<td><code>shipping_address_2</code></td>
					<td><?php esc_html_e( 'Shipping street address line 2', 'open-access-sso' ); ?></td>
				</tr>
				<tr>
					<td><code>shipping_city</code></td>
					<td><?php esc_html_e( 'Shipping city', 'open-access-sso' ); ?></td>
				</tr>
				<tr>
					<td><code>shipping_state</code></td>
					<td><?php esc_html_e( 'Shipping state or province', 'open-access-sso' ); ?></td>
				</tr>
				<tr>
					<td><code>shipping_postcode</code></td>
					<td><?php esc_html_e( 'Shipping postal / ZIP code', 'open-access-sso' ); ?></td>
				</tr>
				<tr>
					<td><code>shipping_country</code></td>
					<td><?php esc_html_e( 'Shipping country (ISO 3166-1 alpha-2 code)', 'open-access-sso' ); ?></td>
				</tr>
			</tbody>
		</table>

		<p class="description">
			<?php
			if ( $oasso_is_oidc ) {
				esc_html_e( 'If a claim is multi-valued, only its first value is used. After login, the SSO user is also linked to any existing WooCommerce guest customer record with a matching email address; records already owned by another WordPress account are never re-linked.', 'open-access-sso' );
			} else {
				esc_html_e( 'If a SAML attribute is multi-valued, only its first value is used. After login, the SSO user is also linked to any existing WooCommerce guest customer record with a matching email address; records already owned by another WordPress account are never re-linked.', 'open-access-sso' );
			}
			?>
		</p>
	</div>

</div><!-- .oasso-woocommerce -->

<?php ob_start(); ?>
(function() {
	'use strict';

	var mapBody   = document.getElementById( 'oasso-woo-map-body' );
	var addButton = document.getElementById( 'oasso-add-woo-map' );
	var mapIndex  = <?php echo (int) ( ! empty( $mappings ) ? count( $mappings ) : 0 ); ?>;

	var billingOptions = <?php
		$billing_opts = '<option value="">' . esc_html__( '-- None --', 'open-access-sso' ) . '</option>';
		foreach ( $billing_fields as $field_key => $field_label ) {
			$billing_opts .= '<option value="' . esc_attr( $field_key ) . '">' . esc_html( $field_label ) . '</option>';
		}
		echo wp_json_encode( $billing_opts );
	?>;

	var shippingOptions = <?php
		$shipping_opts = '<option value="">' . esc_html__( '-- None --', 'open-access-sso' ) . '</option>';
		foreach ( $shipping_fields as $field_key => $field_label ) {
			$shipping_opts .= '<option value="' . esc_attr( $field_key ) . '">' . esc_html( $field_label ) . '</option>';
		}
		echo wp_json_encode( $shipping_opts );
	?>;

	var wooKnownAttrs = <?php echo wp_json_encode( $woo_known_attrs ); ?>;
	var wooAttrOptions = <?php
		if ( $has_woo_attrs ) {
			$opts  = '<option value="">' . esc_html__( '-- Select Attribute --', 'open-access-sso' ) . '</option>';
			foreach ( $woo_known_attrs as $wattr ) {
				$opts .= '<option value="' . esc_attr( $wattr ) . '">' . esc_html( $wattr ) . '</option>';
			}
			$opts .= '<option value="__custom__">' . esc_html__( 'Custom...', 'open-access-sso' ) . '</option>';
			echo wp_json_encode( $opts );
		} else {
			echo '""';
		}
	?>;

	/**
	 * Handle attribute/claim dropdown change for WooCommerce mapping.
	 */
	window.oassoWooAttrChange = function( sel ) {
		var td     = sel.closest( 'td' );
		var hidden = td.querySelector( '.oasso-woo-attr-value' );
		var custom = td.querySelector( '.oasso-woo-attr-custom' );
		if ( sel.value === '__custom__' ) {
			if ( custom ) { custom.style.display = ''; custom.focus(); }
			if ( hidden ) { hidden.value = custom ? custom.value : ''; }
		} else {
			if ( custom ) { custom.style.display = 'none'; }
			if ( hidden ) { hidden.value = sel.value; }
		}
	};

	/**
	 * Create a new mapping row and append it to the table body.
	 */
	function addMapping() {
		var tr = document.createElement( 'tr' );
		tr.className = 'oasso-woo-map-row';

		tr.innerHTML =
			'<td>' +
				'<input type="hidden" name="oasso_woo_map[' + mapIndex + '][saml_attr]" class="oasso-woo-attr-value" value="">' +
				( wooKnownAttrs.length > 0
					? '<select class="oasso-woo-attr-select" onchange="oassoWooAttrChange(this);" aria-label="<?php echo esc_attr( $oasso_attr_term ); ?>">' + wooAttrOptions + '</select>' +
					  '<input type="text" class="regular-text oasso-woo-attr-custom" value="" placeholder="<?php echo esc_attr( $oasso_is_oidc ? __( 'Enter claim name', 'open-access-sso' ) : __( 'Enter attribute name', 'open-access-sso' ) ); ?>" style="display:none;" oninput="this.closest(\'td\').querySelector(\'.oasso-woo-attr-value\').value=this.value;">'
					: '<input type="text" class="regular-text" value="" placeholder="<?php echo esc_attr__( 'e.g. BillingCity', 'open-access-sso' ); ?>" aria-label="<?php echo esc_attr( $oasso_attr_term ); ?>" oninput="this.previousElementSibling.value=this.value;">' ) +
			'</td>' +
			'<td><select name="oasso_woo_map[' + mapIndex + '][billing_field]" aria-label="<?php echo esc_attr__( 'Billing Field', 'open-access-sso' ); ?>">' + billingOptions + '</select></td>' +
			'<td><select name="oasso_woo_map[' + mapIndex + '][shipping_field]" aria-label="<?php echo esc_attr__( 'Shipping Field', 'open-access-sso' ); ?>">' + shippingOptions + '</select></td>' +
			'<td><button type="button" class="button oasso-remove-woo-map" aria-label="<?php echo esc_attr__( 'Remove mapping', 'open-access-sso' ); ?>">&times;</button></td>';

		mapBody.appendChild( tr );
		mapIndex++;
	}

	/**
	 * Remove a mapping row from the table.
	 */
	function removeMapping( event ) {
		if ( event.target.classList.contains( 'oasso-remove-woo-map' ) ) {
			var row = event.target.closest( 'tr' );
			if ( row ) {
				row.remove();
			}
		}
	}

	if ( addButton ) {
		addButton.addEventListener( 'click', addMapping );
	}

	if ( mapBody ) {
		mapBody.addEventListener( 'click', removeMapping );
	}
})();
<?php wp_add_inline_script( 'oasso-admin', ob_get_clean(), 'before' ); ?>
