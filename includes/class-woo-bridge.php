<?php
/**
 * WooCommerce Bridge Module.
 *
 * Maps SAML attributes to WooCommerce customer billing and shipping
 * fields after SSO login. Optionally auto-links the SSO user to an
 * existing WooCommerce customer record by email address.
 *
 * Only loads when WooCommerce is active and the module is enabled
 * in plugin settings.
 *
 * @package OpenAccessSSO
 * @since   1.0.0
 */

namespace OpenAccessSSO; // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedNamespaceFound -- OpenAccessSSO is the plugin's unique namespace (a valid prefix per the WP plugin guidelines).

// Prevent direct access.
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Class Woo_Bridge
 *
 * Implements the WooCommerce integration module, syncing SAML
 * assertion attributes to WooCommerce customer fields on each login.
 *
 * @since 1.0.0
 */
class Woo_Bridge implements Module_Interface {

	/**
	 * Supported WooCommerce customer fields.
	 *
	 * These are the user meta keys that WooCommerce uses for billing
	 * and shipping data. Each key can be a target in the field mapping.
	 *
	 * @since 1.0.0
	 *
	 * @var string[]
	 */
	const WOO_FIELDS = array(
		'billing_first_name',
		'billing_last_name',
		'billing_email',
		'billing_phone',
		'billing_address_1',
		'billing_address_2',
		'billing_city',
		'billing_state',
		'billing_postcode',
		'billing_country',
		'billing_company',
		'shipping_first_name',
		'shipping_last_name',
		'shipping_address_1',
		'shipping_address_2',
		'shipping_city',
		'shipping_state',
		'shipping_postcode',
		'shipping_country',
		'shipping_company',
	);

	/**
	 * Initialise the module by registering WordPress hooks.
	 *
	 * Hooks into the `oasso_post_login` action (priority 20) to map
	 * SAML attributes to WooCommerce fields after the user has been
	 * authenticated and logged in.
	 *
	 * @since 1.0.0
	 *
	 * @return void
	 */
	public function init(): void {
		add_action( 'oasso_post_login', array( $this, 'map_fields' ), 20, 5 );
	}

	/**
	 * Check whether the module can run in the current environment.
	 *
	 * Requires WooCommerce to be installed and active, and the
	 * woocommerce module to be enabled in plugin settings.
	 *
	 * @since 1.0.0
	 *
	 * @return bool True if WooCommerce is active and the module is enabled.
	 */
	public function is_available(): bool {
		return class_exists( 'WooCommerce' ) && oasso_is_module_enabled( 'woocommerce' );
	}

	/**
	 * Return the unique slug for this module.
	 *
	 * @since 1.0.0
	 *
	 * @return string Module slug.
	 */
	public function get_slug(): string {
		return 'woocommerce';
	}

	/*
	|----------------------------------------------------------------------
	| Field Mapping
	|----------------------------------------------------------------------
	*/

	/**
	 * Map SAML attributes to WooCommerce customer fields.
	 *
	 * Called via the `oasso_post_login` action after a successful SSO login.
	 *
	 * Steps:
	 * 1. Load per-IdP field mapping from `oasso_woo_map_{idp_slug}`.
	 * 2. For each mapping entry, look up the SAML attribute value and
	 *    write it to the corresponding WooCommerce user meta field.
	 * 3. Auto-link: if the user's email matches an existing WooCommerce
	 *    customer, update the customer record to point to this user.
	 *
	 * @since 1.0.0
	 *
	 * @param \WP_User $user            The WordPress user object.
	 * @param array    $saml_attributes Parsed SAML assertion attributes.
	 * @param bool     $is_new_user     True if the user account was just created.
	 * @param string   $idp_slug        Slug of the Identity Provider.
	 * @param array    $idp_config      Full IdP configuration array.
	 *
	 * @return void
	 */
	public function map_fields( \WP_User $user, array $saml_attributes, bool $is_new_user, string $idp_slug, array $idp_config ): void {
		// Step 1: Load the per-IdP mapping configuration.
		$mappings = get_option( 'oasso_woo_map_' . sanitize_key( $idp_slug ), array() );

		if ( ! is_array( $mappings ) ) {
			$mappings = array();
		}

		// Step 2: Apply each mapping.
		foreach ( $mappings as $mapping ) {
			$saml_attr = isset( $mapping['saml_attr'] ) ? $mapping['saml_attr'] : '';

			if ( empty( $saml_attr ) || ! isset( $saml_attributes[ $saml_attr ] ) ) {
				continue;
			}

			$value = $saml_attributes[ $saml_attr ];

			// If the attribute is multi-valued, use the first value.
			if ( is_array( $value ) ) {
				$value = ! empty( $value ) ? reset( $value ) : '';
			}

			$value = sanitize_text_field( (string) $value );

			if ( '' === $value ) {
				continue;
			}

			// New format: billing_field and shipping_field.
			$billing_field  = isset( $mapping['billing_field'] ) ? $mapping['billing_field'] : '';
			$shipping_field = isset( $mapping['shipping_field'] ) ? $mapping['shipping_field'] : '';

			// Backwards compatibility: old format used a single woo_field.
			if ( empty( $billing_field ) && empty( $shipping_field ) && ! empty( $mapping['woo_field'] ) ) {
				$old_field = $mapping['woo_field'];
				if ( in_array( $old_field, self::WOO_FIELDS, true ) ) {
					update_user_meta( $user->ID, $old_field, $value );
				}
				continue;
			}

			if ( ! empty( $billing_field ) && in_array( $billing_field, self::WOO_FIELDS, true ) ) {
				update_user_meta( $user->ID, $billing_field, $value );
			}

			if ( ! empty( $shipping_field ) && in_array( $shipping_field, self::WOO_FIELDS, true ) ) {
				update_user_meta( $user->ID, $shipping_field, $value );
			}
		}

		// Step 3: Auto-link SSO user to existing WooCommerce customer by email.
		$this->auto_link_customer( $user );
	}

	/*
	|----------------------------------------------------------------------
	| Auto-Link Customer
	|----------------------------------------------------------------------
	*/

	/**
	 * Link the SSO user to an existing WooCommerce customer by email.
	 *
	 * If WooCommerce's customer data store has a guest customer record
	 * with the same email address, this method updates that record to
	 * reference the authenticated user's ID.
	 *
	 * @since 1.0.0
	 *
	 * @param \WP_User $user The WordPress user object.
	 *
	 * @return void
	 */
	private function auto_link_customer( \WP_User $user ): void {
		if ( empty( $user->user_email ) ) {
			return;
		}

		// Use WooCommerce's customer data store if available.
		if ( ! function_exists( 'wc_get_customer_id_by_email' ) ) {
			// Fallback: look up via wc_customer_lookup table directly.
			$this->auto_link_via_lookup_table( $user );
			return;
		}

		// wc_get_customer_id_by_email returns the WP user ID if found.
		// If it returns a different user ID, the customer already belongs
		// to another account and we should not re-link.
		$existing_user_id = wc_get_customer_id_by_email( $user->user_email );

		if ( $existing_user_id && (int) $existing_user_id !== $user->ID ) {
			// Customer record belongs to a different WordPress user — don't re-link.
			return;
		}

		if ( ! $existing_user_id ) {
			// No WooCommerce customer record exists yet — fall back to the
			// lookup table to find and link a guest (user_id = 0) record.
			$this->auto_link_via_lookup_table( $user );
		}
	}

	/**
	 * Link SSO user to WooCommerce customer via the lookup table.
	 *
	 * Queries the `wc_customer_lookup` table for a guest record (user_id = 0)
	 * matching the user's email, and updates it to reference the SSO user.
	 *
	 * @since 1.0.0
	 *
	 * @param \WP_User $user The WordPress user object.
	 *
	 * @return void
	 */
	private function auto_link_via_lookup_table( \WP_User $user ): void {
		global $wpdb;

		$table_name = $wpdb->prefix . 'wc_customer_lookup';

		// Check if the lookup table exists.
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$table_exists = $wpdb->get_var(
			$wpdb->prepare( 'SHOW TABLES LIKE %s', $table_name )
		);

		if ( $table_name !== $table_exists ) {
			return;
		}

		// Find guest customer records (user_id = 0) with matching email.
		// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter -- $table_name is $wpdb->prefix . 'wc_customer_lookup' (WooCommerce schema); user email binds via prepare().
		$customer_id = $wpdb->get_var(
			$wpdb->prepare(
				"SELECT customer_id FROM {$table_name} WHERE email = %s AND user_id = 0 LIMIT 1",
				$user->user_email
			)
		);
		// phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter

		if ( ! $customer_id ) {
			return;
		}

		// Link the guest customer record to the SSO user.
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$wpdb->update(
			$table_name,
			array( 'user_id' => $user->ID ),
			array( 'customer_id' => (int) $customer_id ),
			array( '%d' ),
			array( '%d' )
		);
	}

	/*
	|----------------------------------------------------------------------
	| Helpers
	|----------------------------------------------------------------------
	*/

	/**
	 * Return the list of supported WooCommerce fields.
	 *
	 * Provides human-readable labels for each field, suitable for use
	 * in admin UI dropdowns.
	 *
	 * @since 1.0.0
	 *
	 * @return array<string, string> Associative array of field_key => label.
	 */
	public static function get_field_labels(): array {
		return array(
			'billing_first_name'  => __( 'Billing First Name', 'open-access-sso' ),
			'billing_last_name'   => __( 'Billing Last Name', 'open-access-sso' ),
			'billing_email'       => __( 'Billing Email', 'open-access-sso' ),
			'billing_phone'       => __( 'Billing Phone', 'open-access-sso' ),
			'billing_address_1'   => __( 'Billing Address 1', 'open-access-sso' ),
			'billing_address_2'   => __( 'Billing Address 2', 'open-access-sso' ),
			'billing_city'        => __( 'Billing City', 'open-access-sso' ),
			'billing_state'       => __( 'Billing State', 'open-access-sso' ),
			'billing_postcode'    => __( 'Billing Postcode', 'open-access-sso' ),
			'billing_country'     => __( 'Billing Country', 'open-access-sso' ),
			'billing_company'     => __( 'Billing Company', 'open-access-sso' ),
			'shipping_first_name' => __( 'Shipping First Name', 'open-access-sso' ),
			'shipping_last_name'  => __( 'Shipping Last Name', 'open-access-sso' ),
			'shipping_address_1'  => __( 'Shipping Address 1', 'open-access-sso' ),
			'shipping_address_2'  => __( 'Shipping Address 2', 'open-access-sso' ),
			'shipping_city'       => __( 'Shipping City', 'open-access-sso' ),
			'shipping_state'      => __( 'Shipping State', 'open-access-sso' ),
			'shipping_postcode'   => __( 'Shipping Postcode', 'open-access-sso' ),
			'shipping_country'    => __( 'Shipping Country', 'open-access-sso' ),
			'shipping_company'    => __( 'Shipping Company', 'open-access-sso' ),
		);
	}
}
