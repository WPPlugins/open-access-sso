<?php
/**
 * Role Mapper Module.
 *
 * Resolves and applies WordPress roles based on SAML attribute values
 * using configurable per-IdP rules with priority ordering. Supports
 * exact match, contains, and regex match types.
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
 * Class Role_Mapper
 *
 * Evaluates SAML attributes against configured rules to determine
 * which WordPress roles a user should receive after SSO login.
 *
 * @since 1.0.0
 */
class Role_Mapper implements Module_Interface {

	/**
	 * Initialise the module by registering WordPress hooks.
	 *
	 * Hooks into the `oasso_apply_roles` action fired by the Login Handler
	 * after a successful SAML assertion has been processed.
	 *
	 * @since 1.0.0
	 *
	 * @return void
	 */
	public function init(): void {
		add_action( 'oasso_apply_roles', array( $this, 'apply_roles' ), 10, 4 );
	}

	/**
	 * Check whether the module is enabled.
	 *
	 * @since 1.0.0
	 *
	 * @return bool True if the role_mapping module is enabled in settings.
	 */
	public function is_available(): bool {
		return oasso_is_module_enabled( 'role_mapping' );
	}

	/**
	 * Return the unique slug for this module.
	 *
	 * @since 1.0.0
	 *
	 * @return string Module slug.
	 */
	public function get_slug(): string {
		return 'role_mapping';
	}

	/*
	|----------------------------------------------------------------------
	| Role Resolution Engine
	|----------------------------------------------------------------------
	*/

	/**
	 * Resolve WordPress roles from SAML attributes using configured rules.
	 *
	 * Steps:
	 * 1. Load rules from `oasso_role_rules_{idp_slug}` option.
	 * 2. Sort rules by priority (lower number = higher priority).
	 * 3. Evaluate each rule against SAML attributes.
	 * 4. Collect matching roles; fall back to default role if none match.
	 * 5. Apply the `oasso_filter_roles` filter via Hook_API.
	 * 6. Fire the `oasso_role_resolved` action via Hook_API.
	 *
	 * @since 1.0.0
	 *
	 * @param array    $saml_attributes Parsed SAML assertion attributes.
	 * @param string   $idp_slug        Slug of the Identity Provider.
	 * @param \WP_User $user            The WordPress user object.
	 *
	 * @return string[] Array of WordPress role slugs to assign.
	 */
	public function resolve( array $saml_attributes, string $idp_slug, \WP_User $user ): array {
		// Step 1: Load rules.
		$rules = get_option( 'oasso_role_rules_' . sanitize_key( $idp_slug ), array() );

		if ( ! is_array( $rules ) ) {
			$rules = array();
		}

		// Step 2: Sort by priority (lower number = higher priority).
		usort(
			$rules,
			function ( $a, $b ) {
				$priority_a = isset( $a['priority'] ) ? (int) $a['priority'] : 999;
				$priority_b = isset( $b['priority'] ) ? (int) $b['priority'] : 999;
				return $priority_a - $priority_b;
			}
		);

		// Step 3-4: Evaluate rules and collect matching roles.
		$resolved_roles = array();

		foreach ( $rules as $rule ) {
			if ( $this->evaluate_rule( $rule, $saml_attributes ) ) {
				$wp_role = isset( $rule['wp_role'] ) ? sanitize_text_field( $rule['wp_role'] ) : '';
				if ( ! empty( $wp_role ) && ! in_array( $wp_role, $resolved_roles, true ) ) {
					$resolved_roles[] = $wp_role;
				}
			}
		}

		// Step 4 (continued): Fall back to default role if no rules matched.
		// When `deny_unmapped` is enabled, skip the fallback — the admin UI
		// promises that "the default role fallback is bypassed", and
		// apply_roles() needs $resolved_roles empty here to actually deny.
		if ( empty( $resolved_roles ) ) {
			$deny_unmapped = (bool) get_option( 'oasso_role_deny_unmapped_' . sanitize_key( $idp_slug ), false );

			if ( ! $deny_unmapped ) {
				$default_role = $this->resolve_default_role( $idp_slug );

				if ( '' !== $default_role ) {
					$resolved_roles[] = $default_role;
				}
			}
		}

		// Step 5: Apply the oasso_filter_roles filter.
		$idp_config = oasso_get_idp_config( $idp_slug );
		$idp_config = is_array( $idp_config ) ? $idp_config : array();

		$resolved_roles = Hook_API::filter_roles( $resolved_roles, $user, $saml_attributes, $idp_slug, $idp_config );

		// Step 6: Fire the oasso_role_resolved action.
		Hook_API::fire_role_resolved( $user, $saml_attributes, $resolved_roles, $idp_slug, $idp_config );

		return $resolved_roles;
	}

	/*
	|----------------------------------------------------------------------
	| Privileged-role guard
	|----------------------------------------------------------------------
	*/

	/**
	 * Capabilities that mark a WordPress role as administrator-level.
	 *
	 * Assigning any role carrying one of these capabilities through SSO is
	 * gated behind the `allow_privileged_roles` setting (default off), so a
	 * role-mapping rule cannot silently elevate an auto-provisioned SSO user
	 * to a role that can take over the site.
	 *
	 * @since 2.1.2
	 * @var string[]
	 */
	private const PRIVILEGED_CAPS = array(
		'manage_options',
		'edit_users',
		'promote_users',
		'create_users',
		'delete_users',
	);

	/**
	 * Determine whether a role grants administrator-level capabilities.
	 *
	 * @since 2.1.2
	 *
	 * @param string $role WordPress role slug.
	 *
	 * @return bool True if the role carries any administrator-level capability.
	 */
	public function is_privileged_role( string $role ): bool {
		// Fail-safe: the built-in administrator is always privileged, even if
		// the role object cannot be loaded for some reason.
		if ( 'administrator' === $role ) {
			return true;
		}

		$role_obj = get_role( $role );
		if ( ! $role_obj || empty( $role_obj->capabilities ) || ! is_array( $role_obj->capabilities ) ) {
			return false;
		}

		foreach ( self::PRIVILEGED_CAPS as $cap ) {
			if ( ! empty( $role_obj->capabilities[ $cap ] ) ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Remove administrator-level roles unless the admin has opted in.
	 *
	 * Unless `allow_privileged_roles` is enabled, SSO must not assign any role
	 * that carries administrator-level capabilities. This is applied before the
	 * deny-unmapped and preserve/overwrite logic in {@see apply_roles()} so that
	 * neither branch can elevate the user. When stripping the privileged role(s)
	 * would otherwise leave the user with no role at all, the (non-privileged)
	 * default role is substituted so a legitimately-mapped user is not left
	 * role-less.
	 *
	 * @since 2.1.2
	 *
	 * @param string[] $roles    Roles resolved from the mapping rules.
	 * @param string   $idp_slug Slug of the Identity Provider.
	 *
	 * @return string[] The roles that may actually be assigned.
	 */
	private function filter_assignable_roles( array $roles, string $idp_slug ): array {
		if ( oasso_get_setting( 'allow_privileged_roles', false ) ) {
			return $roles;
		}

		$allowed = array();
		$refused = array();

		foreach ( $roles as $role ) {
			if ( $this->is_privileged_role( $role ) ) {
				$refused[] = $role;
			} else {
				$allowed[] = $role;
			}
		}

		if ( empty( $refused ) ) {
			return $allowed;
		}

		Debug_Logger::log(
			'role_refused',
			'Refused administrator-level role(s) for SSO user; allow_privileged_roles is off',
			array(
				'idp_slug' => $idp_slug,
				'roles'    => implode( ',', $refused ),
			)
		);

		// Do not leave the user role-less; substitute the (non-privileged)
		// default role instead.
		if ( empty( $allowed ) ) {
			$default = $this->resolve_default_role( $idp_slug );
			$allowed[] = ( '' !== $default && ! $this->is_privileged_role( $default ) ) ? $default : 'subscriber';
		}

		return $allowed;
	}

	/**
	 * Resolve the default role for an IdP.
	 *
	 * Prefers the per-IdP default, then the site-wide `default_role`, and
	 * normalises the value. Shared by {@see resolve()} and the privileged-role
	 * fallback in {@see filter_assignable_roles()}.
	 *
	 * @since 2.1.2
	 *
	 * @param string $idp_slug Slug of the Identity Provider.
	 *
	 * @return string Default role slug, or empty string if none configured.
	 */
	private function resolve_default_role( string $idp_slug ): string {
		$default_role = get_option( 'oasso_role_default_' . sanitize_key( $idp_slug ), '' );

		if ( empty( $default_role ) ) {
			$default_role = get_option( 'default_role', 'subscriber' );
		}

		return is_string( $default_role ) ? sanitize_text_field( $default_role ) : '';
	}

	/*
	|----------------------------------------------------------------------
	| Role Application
	|----------------------------------------------------------------------
	*/

	/**
	 * Apply resolved roles to a WordPress user.
	 *
	 * Called via the `oasso_apply_roles` action hook fired by the Login Handler.
	 *
	 * Behaviour is controlled by per-IdP settings:
	 * - `oasso_role_deny_unmapped_{slug}`: If true and no roles resolved,
	 *   the user is logged out and redirected with an error.
	 * - `oasso_role_preserve_{slug}`: If true, resolved roles are merged
	 *   with existing roles. If false, existing roles are replaced.
	 *
	 * @since 1.0.0
	 *
	 * @param \WP_User $user            The WordPress user object.
	 * @param array    $saml_attributes Parsed SAML assertion attributes.
	 * @param string   $idp_slug        Slug of the Identity Provider.
	 * @param array    $idp_config      Full IdP configuration array.
	 *
	 * @return void
	 */
	public function apply_roles( \WP_User $user, array $saml_attributes, string $idp_slug, array $idp_config ): void {
		// Resolve roles from SAML attributes.
		$resolved_roles = $this->resolve( $saml_attributes, $idp_slug, $user );

		// Privileged-role guard: unless the admin has explicitly opted in, SSO
		// must not assign administrator-level roles. Applied before the
		// deny-unmapped and preserve/overwrite logic so neither path can
		// silently elevate an auto-provisioned SSO user.
		$resolved_roles = $this->filter_assignable_roles( $resolved_roles, $idp_slug );

		// Check deny-unmapped setting.
		$deny_unmapped = get_option( 'oasso_role_deny_unmapped_' . sanitize_key( $idp_slug ), false );

		if ( $deny_unmapped && empty( $resolved_roles ) ) {
			wp_logout();
			wp_safe_redirect( oasso_login_error_url( __( 'Login denied: no matching role mapping found for your account.', 'open-access-sso' ) ) );
			exit;
		}

		// Check preserve-roles setting.
		$preserve_roles = get_option( 'oasso_role_preserve_' . sanitize_key( $idp_slug ), false );

		if ( $preserve_roles ) {
			// Merge mode: only add new roles, do not remove existing ones.
			foreach ( $resolved_roles as $role ) {
				if ( wp_roles()->is_role( $role ) && ! in_array( $role, (array) $user->roles, true ) ) {
					$user->add_role( $role );
				}
			}
		} else {
			// Overwrite mode: remove all current roles, then add resolved ones.
			$current_roles = (array) $user->roles;

			foreach ( $current_roles as $role ) {
				$user->remove_role( $role );
			}

			foreach ( $resolved_roles as $role ) {
				if ( wp_roles()->is_role( $role ) ) {
					$user->add_role( $role );
				}
			}
		}
	}

	/*
	|----------------------------------------------------------------------
	| Rule Evaluation
	|----------------------------------------------------------------------
	*/

	/**
	 * Evaluate a single rule against the SAML attributes.
	 *
	 * Retrieves the SAML attribute value specified by the rule. If the
	 * value is an array (multi-valued attribute), each element is tested
	 * individually. Returns true if any element matches the rule.
	 *
	 * Supported match types:
	 * - `exact`:    Case-insensitive strict string comparison.
	 * - `contains`: Case-insensitive substring check.
	 * - `regex`:    Regular expression match via preg_match.
	 *
	 * @since 1.0.0
	 *
	 * @param array $rule            The rule definition with keys: saml_attr,
	 *                               match_type, match_value, wp_role.
	 * @param array $saml_attributes Parsed SAML assertion attributes.
	 *
	 * @return bool True if the rule matches, false otherwise.
	 */
	private function evaluate_rule( array $rule, array $saml_attributes ): bool {
		$attr_name   = isset( $rule['saml_attr'] ) ? $rule['saml_attr'] : '';
		$match_type  = isset( $rule['match_type'] ) ? $rule['match_type'] : '';
		$match_value = isset( $rule['match_value'] ) ? $rule['match_value'] : '';

		// The attribute must exist in the SAML data.
		if ( empty( $attr_name ) || ! isset( $saml_attributes[ $attr_name ] ) ) {
			return false;
		}

		$attr_value = $saml_attributes[ $attr_name ];

		// Normalise to array for uniform handling of single and multi-valued attributes.
		if ( ! is_array( $attr_value ) ) {
			$attr_value = array( $attr_value );
		}

		foreach ( $attr_value as $single_value ) {
			// Ensure we are comparing strings.
			$single_value = (string) $single_value;

			switch ( $match_type ) {
				case 'exact':
					if ( 0 === strcasecmp( $single_value, $match_value ) ) {
						return true;
					}
					break;

				case 'contains':
					if ( false !== stripos( $single_value, $match_value ) ) {
						return true;
					}
					break;

				case 'regex':
					// Suppress warnings from malformed patterns.
					// Limit backtracking to prevent ReDoS from catastrophic patterns.
					// ini_set may sit in the host's disable_functions — on
					// PHP 8 a disabled function is UNDEFINED and calling it
					// would fatal the SAML login, so existence-check first
					// (WP core guards its own ini_set calls the same way);
					// on such hosts the regex runs at the host's own limit.
					$can_tune   = function_exists( 'ini_get' ) && function_exists( 'ini_set' );
					$prev_limit = $can_tune ? ini_get( 'pcre.backtrack_limit' ) : false;
					if ( $can_tune ) {
						ini_set( 'pcre.backtrack_limit', 10000 ); // phpcs:ignore WordPress.PHP.IniSet.Risky, Squiz.PHP.DiscouragedFunctions.Discouraged -- ReDoS hardening before user-supplied regex; reverted immediately after.
					}
					// phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
					$matched = ! empty( $match_value ) && @preg_match( $match_value, $single_value );
					if ( $can_tune ) {
						ini_set( 'pcre.backtrack_limit', $prev_limit ); // phpcs:ignore WordPress.PHP.IniSet.Risky, Squiz.PHP.DiscouragedFunctions.Discouraged -- restore prior limit.
					}
					if ( $matched ) {
						return true;
					}
					break;
			}
		}

		return false;
	}
}
