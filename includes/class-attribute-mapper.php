<?php
/**
 * Attribute Mapper Module.
 *
 * Maps SAML assertion attributes to WordPress user profile fields
 * and custom user meta. Each Identity Provider can have its own
 * mapping configuration stored in `oasso_attr_map_{slug}`.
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
 * Class Attribute_Mapper
 *
 * Listens on the `oasso_apply_attributes` action (fired by Login_Handler)
 * and writes mapped SAML attribute values to WordPress user fields and meta.
 *
 * @since 1.0.0
 */
class Attribute_Mapper implements Module_Interface {

	/**
	 * Standard WordPress user fields that can be updated via wp_update_user().
	 *
	 * @since 1.0.0
	 * @var string[]
	 */
	const STANDARD_FIELDS = array(
		'user_email',
		'user_login',
		'user_nicename',
		'first_name',
		'last_name',
		'display_name',
		'nickname',
		'description',
		'user_url',
	);

	/**
	 * Initialise the module by registering WordPress hooks.
	 *
	 * Hooks into the `oasso_apply_attributes` action that Login_Handler
	 * fires after a successful SAML login.
	 *
	 * @since 1.0.0
	 *
	 * @return void
	 */
	public function init(): void {
		add_action( 'oasso_apply_attributes', array( $this, 'apply_attributes' ), 10, 4 );
	}

	/**
	 * Check whether the module can run. Attribute mapping is core
	 * functionality — without it, no SAML attribute reaches the WP user
	 * profile and `do_action( 'oasso_apply_attributes', ... )` fires into
	 * the void. The dashboard UI exposes a single 'core' module slug
	 * (page-dashboard.php) that is forced-on and labelled "Core SSO
	 * (includes Attribute Mapping & Redirect Rules)" — never an
	 * 'attribute_mapping' slug. Pre-1.5.4 this method gated the module
	 * on `oasso_is_module_enabled('attribute_mapping')`, which never
	 * matched the saved value, so first/last/email never propagated on
	 * any production install (only the test-env seed SQL happened to
	 * include the slug, masking the bug during development).
	 *
	 * @since 1.0.0
	 *
	 * @return bool Always true — attribute mapping is part of core.
	 */
	public function is_available(): bool {
		return true;
	}

	/**
	 * Return the unique slug for this module.
	 *
	 * @since 1.0.0
	 *
	 * @return string Module slug.
	 */
	public function get_slug(): string {
		return 'attribute_mapping';
	}

	/*
	|----------------------------------------------------------------------
	| Mapping Engine
	|----------------------------------------------------------------------
	*/

	/**
	 * Map SAML attributes to WordPress field names using the IdP mapping rules.
	 *
	 * Reads the mapping configuration from `oasso_attr_map_{idp_slug}` and
	 * resolves each rule against the provided SAML attributes. SAML attribute
	 * values are often multi-valued arrays; this method uses the first value.
	 *
	 * The resulting array is passed through {@see Hook_API::filter_attributes()}
	 * before being returned, allowing third-party code to modify mappings.
	 *
	 * @since 1.0.0
	 *
	 * @param array  $saml_attributes Parsed SAML assertion attributes.
	 * @param string $idp_slug        Slug of the Identity Provider.
	 *
	 * @return array Mapped key-value pairs (e.g. ['user_email' => 'john@example.com', 'meta:department' => 'Engineering']).
	 */
	public function map( array $saml_attributes, string $idp_slug, array $idp_config = array() ): array {
		$rules            = get_option( 'oasso_attr_map_' . sanitize_key( $idp_slug ) );
		$rules_source     = 'option';

		if ( empty( $rules ) || ! is_array( $rules ) ) {
			$rules        = $this->get_default_map();
			$rules_source = 'default';
		}

		$mapped       = array();
		$rules_missed = array();

		foreach ( $rules as $rule ) {
			if ( empty( $rule['saml_attr'] ) || empty( $rule['wp_field'] ) ) {
				continue;
			}

			$saml_key = $rule['saml_attr'];
			$wp_field = $rule['wp_field'];

			// Look up the SAML attribute value.
			if ( ! isset( $saml_attributes[ $saml_key ] ) ) {
				$rules_missed[] = $saml_key . ' → ' . $wp_field;
				continue;
			}

			$value = $saml_attributes[ $saml_key ];

			// SAML attributes can be multi-valued arrays — use the first value.
			if ( is_array( $value ) ) {
				$value = ! empty( $value ) ? reset( $value ) : '';
			}

			if ( '' === $value ) {
				$rules_missed[] = $saml_key . ' → ' . $wp_field . ' (empty)';
				continue;
			}

			$mapped[ $wp_field ] = $value;
		}

		$mapped_pre_filter = $mapped;
		$mapped            = (array) Hook_API::filter_attributes( $mapped, $saml_attributes, $idp_slug, $idp_config );

		// Diagnostic snapshot — proves what map() actually returned for this IdP
		// on this assertion, and whether `oasso_filter_attributes` removed any
		// keys we set. Lets an admin compare the live behaviour against their
		// configured rules without a debugger or dev environment.
		Debug_Logger::log(
			'attributes_mapped',
			'Attribute_Mapper produced mapped fields',
			array(
				'idp_slug'            => $idp_slug,
				'rules_source'        => $rules_source,
				'rules_count'         => count( $rules ),
				'mapped_fields'       => array_keys( $mapped_pre_filter ),
				'mapped_after_filter' => array_keys( $mapped ),
				'rules_missed'        => $rules_missed,
			)
		);

		return $mapped;
	}

	/**
	 * Apply mapped SAML attributes to a WordPress user profile.
	 *
	 * Called via the `oasso_apply_attributes` action hook fired by Login_Handler
	 * during SAML login processing.
	 *
	 * - Standard WP fields (user_email, first_name, etc.) are written via
	 *   `wp_update_user()`.
	 * - Fields prefixed with `meta:` are written as custom user meta via
	 *   `update_user_meta()`.
	 * - If no explicit email mapping exists, the NameID is checked as a
	 *   fallback email source.
	 *
	 * @since 1.0.0
	 *
	 * @param \WP_User $user            The WordPress user object.
	 * @param array    $saml_attributes Parsed SAML assertion attributes.
	 * @param string   $idp_slug        Slug of the Identity Provider.
	 *
	 * @return void
	 */
	public function apply_attributes( \WP_User $user, array $saml_attributes, string $idp_slug, array $idp_config = array() ): void {
		$mapped = $this->map( $saml_attributes, $idp_slug, $idp_config );

		if ( empty( $mapped ) ) {
			return;
		}

		$userdata   = array( 'ID' => $user->ID );
		$has_update = false;

		foreach ( $mapped as $wp_field => $value ) {
			// Handle custom user meta fields (prefixed with "meta:").
			if ( 0 === strpos( $wp_field, 'meta:' ) ) {
				$meta_key = sanitize_key( substr( $wp_field, 5 ) );

				// Never let IdP-supplied values write privilege/session meta
				// keys (wp_capabilities, wp_user_level, session_tokens, …),
				// even if such a mapping reached the config by typo or import
				// (CWE — defense-in-depth; see oasso_is_protected_meta_key()).
				if ( '' !== $meta_key && ! oasso_is_protected_meta_key( $meta_key ) ) {
					update_user_meta( $user->ID, $meta_key, sanitize_text_field( $value ) );
				} elseif ( '' !== $meta_key ) {
					// Gated on debug_mode (never $force): this runs on every
					// login, and a hostile IdP sending the attribute each time
					// must not be able to churn the capped debug log.
					Debug_Logger::log(
						'attribute_meta_refused',
						'Attribute mapping onto a protected meta key was refused',
						array(
							'idp_slug' => $idp_slug,
							'meta_key' => $meta_key, // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key -- debug-log context key, not a query argument.
							'user_id'  => $user->ID,
						)
					);
				}

				continue;
			}

			// Handle standard WordPress user fields.
			if ( in_array( $wp_field, self::STANDARD_FIELDS, true ) ) {
				// user_login should only be set during user creation, not updates.
				if ( 'user_login' === $wp_field ) {
					continue;
				}

				// Sanitise email addresses specifically.
				if ( 'user_email' === $wp_field ) {
					$value = sanitize_email( $value );

					if ( ! is_email( $value ) ) {
						continue;
					}

					// Do not change email if it belongs to a different user.
					$existing = get_user_by( 'email', $value );
					if ( $existing && $existing->ID !== $user->ID ) {
						continue;
					}

					// A compromised IdP can assert a new email to move the
					// user's identity to an attacker-controlled address and
					// then run a password reset. Only accept changes when an
					// admin has explicitly opted in; no-op assertions (same
					// value) pass through either way.
					if ( $value !== $user->user_email
						&& ! oasso_get_setting( 'allow_email_overwrite', false ) ) {
						continue;
					}
				} elseif ( 'user_url' === $wp_field ) {
					$value = esc_url_raw( $value );
				} elseif ( 'user_nicename' === $wp_field ) {
					$value = sanitize_title( $value );
				} elseif ( 'description' === $wp_field ) {
					$value = wp_kses_post( $value );
				} else {
					$value = sanitize_text_field( $value );
				}

				$userdata[ $wp_field ] = $value;
				$has_update            = true;
			}
		}

		// Handle NameID to user_email fallback — if no explicit email mapping
		// produced a result, check if NameID is a valid email and apply it.
		if ( ! isset( $userdata['user_email'] ) ) {
			$name_id = get_user_meta( $user->ID, 'oasso_name_id', true );

			if ( ! empty( $name_id ) && is_email( $name_id ) ) {
				$email    = sanitize_email( $name_id );
				$existing = get_user_by( 'email', $email );

				// Only update if the email is not taken by another user, and
				// either unchanged or admin has opted into email overwrites
				// (matches the explicit user_email branch above).
				if ( ( ! $existing || $existing->ID === $user->ID )
					&& ( $email === $user->user_email
						|| oasso_get_setting( 'allow_email_overwrite', false ) ) ) {
					$userdata['user_email'] = $email;
					$has_update             = true;
				}
			}
		}

		if ( $has_update ) {
			// Capture before/after snapshots of first_name and last_name so
			// the audit log can show whether wp_update_user actually wrote
			// the values, or whether some `pre_user_*` / `update_user_meta`
			// filter on the host site silently rejected them. Empty strings
			// are stored as the literal empty string by get_user_meta so
			// "before" being '' is a valid baseline.
			$before = array(
				'first_name' => isset( $userdata['first_name'] )
					? (string) get_user_meta( $user->ID, 'first_name', true )
					: null,
				'last_name'  => isset( $userdata['last_name'] )
					? (string) get_user_meta( $user->ID, 'last_name', true )
					: null,
			);

			$result = wp_update_user( $userdata );

			$after = array(
				'first_name' => isset( $userdata['first_name'] )
					? (string) get_user_meta( $user->ID, 'first_name', true )
					: null,
				'last_name'  => isset( $userdata['last_name'] )
					? (string) get_user_meta( $user->ID, 'last_name', true )
					: null,
			);

			$diff = array();
			foreach ( array( 'first_name', 'last_name' ) as $field ) {
				if ( null === $before[ $field ] ) {
					continue;
				}
				$diff[ $field ] = array(
					'sent_len'   => strlen( (string) $userdata[ $field ] ),
					'before_len' => strlen( $before[ $field ] ),
					'after_len'  => strlen( $after[ $field ] ),
					'changed'    => $before[ $field ] !== $after[ $field ],
					// Sent === after means our value landed verbatim. Sent !== after
					// AND changed === true means a host-side filter rewrote the
					// value mid-flight (e.g. WPML translation hook). Sent !== after
					// AND changed === false means the meta wasn't written at all.
					'verbatim'   => (string) $userdata[ $field ] === $after[ $field ],
				);
			}

			if ( is_wp_error( $result ) ) {
				Debug_Logger::log(
					'userdata_update_failed',
					'wp_update_user returned WP_Error',
					array(
						'user_id'        => $user->ID,
						'error_code'     => $result->get_error_code(),
						'error_message'  => $result->get_error_message(),
						'updated_fields' => array_keys( $userdata ),
					)
				);
			} else {
				Debug_Logger::log(
					'userdata_updated',
					'wp_update_user invoked',
					array(
						'user_id'        => $user->ID,
						'updated_fields' => array_keys( $userdata ),
						'name_diff'      => $diff,
					)
				);
			}
		}
	}

	/**
	 * Return a sensible default attribute mapping.
	 *
	 * Used when no custom mapping has been configured for an IdP. Maps
	 * common SAML attribute names to WordPress user fields.
	 *
	 * @since 1.0.0
	 *
	 * @return array[] Array of mapping rule arrays.
	 */
	public function get_default_map(): array {
		return array(
			array(
				'saml_attr' => 'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress',
				'wp_field'  => 'user_email',
			),
			array(
				'saml_attr' => 'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname',
				'wp_field'  => 'first_name',
			),
			array(
				'saml_attr' => 'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname',
				'wp_field'  => 'last_name',
			),
		);
	}
}
