<?php
/**
 * Redirect Rules Module.
 *
 * Routes users to different URLs after SSO login based on their
 * resolved WordPress roles or specific SAML attribute values.
 *
 * @package OpenAccessSSO
 * @since   1.1.0
 */

namespace OpenAccessSSO; // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedNamespaceFound -- OpenAccessSSO is the plugin's unique namespace (a valid prefix per the WP plugin guidelines).

// Prevent direct access.
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Class Redirect_Rules
 *
 * Per-IdP ordered redirect rules evaluated after SSO login.
 *
 * @since 1.1.0
 */
class Redirect_Rules implements Module_Interface {

	/**
	 * Valid match-on types.
	 *
	 * @since 1.1.0
	 * @var string[]
	 */
	private const VALID_MATCH_ON = array( 'role', 'attribute' );

	/**
	 * Valid condition types.
	 *
	 * @since 1.1.0
	 * @var string[]
	 */
	private const VALID_CONDITIONS = array( 'equals', 'contains', 'regex' );

	/**
	 * Initialise the module.
	 *
	 * @since 1.1.0
	 *
	 * @return void
	 */
	public function init(): void {
		add_filter( 'oasso_filter_redirect_url', array( $this, 'apply_redirect_rules' ), 10, 5 );
	}

	/**
	 * Check whether the module can run.
	 *
	 * @since 1.1.0
	 *
	 * @return bool Always true.
	 */
	public function is_available(): bool {
		return true;
	}

	/**
	 * Return the unique slug for this module.
	 *
	 * @since 1.1.0
	 *
	 * @return string Module slug.
	 */
	public function get_slug(): string {
		return 'redirect_rules';
	}

	/*
	|----------------------------------------------------------------------
	| Rule Evaluation
	|----------------------------------------------------------------------
	*/

	/**
	 * Evaluate redirect rules and override the redirect URL.
	 *
	 * Hooked to oasso_filter_redirect_url. First matching rule wins.
	 * Falls back to per-IdP default URL if no rules match.
	 *
	 * @since 1.1.0
	 *
	 * @param string   $redirect_url    Current redirect URL.
	 * @param \WP_User $user            The WordPress user.
	 * @param array    $saml_attributes SAML assertion attributes.
	 * @param string   $idp_slug        IdP slug.
	 * @param array    $idp_config      IdP configuration.
	 *
	 * @return string The redirect URL (possibly overridden).
	 */
	public function apply_redirect_rules( string $redirect_url, \WP_User $user, array $saml_attributes, string $idp_slug, array $idp_config ): string {
		$rules = self::get_rules( $idp_slug );

		foreach ( $rules as $rule ) {
			if ( $this->rule_matches( $rule, $user, $saml_attributes ) ) {
				$url = $this->resolve_url( $rule['redirect'] );
				if ( ! empty( $url ) ) {
					return $url;
				}
			}
		}

		// Fall back to per-IdP default redirect URL.
		$default_url = self::get_default_url( $idp_slug );
		if ( ! empty( $default_url ) ) {
			return $this->resolve_url( $default_url );
		}

		return $redirect_url;
	}

	/**
	 * Check if a single rule matches the current user/attributes.
	 *
	 * @since 1.1.0
	 *
	 * @param array    $rule            The rule definition.
	 * @param \WP_User $user            The WordPress user.
	 * @param array    $saml_attributes SAML assertion attributes.
	 *
	 * @return bool Whether the rule matches.
	 */
	private function rule_matches( array $rule, \WP_User $user, array $saml_attributes ): bool {
		$match_on  = $rule['match_on'] ?? '';
		$condition = $rule['condition'] ?? 'equals';
		$value     = $rule['value'] ?? '';

		if ( 'role' === $match_on ) {
			// Check against user's WordPress roles.
			foreach ( $user->roles as $role ) {
				if ( $this->condition_matches( $role, $condition, $value ) ) {
					return true;
				}
			}
			return false;
		}

		if ( 'attribute' === $match_on ) {
			$attr_key    = $rule['attribute'] ?? '';
			$attr_values = $saml_attributes[ $attr_key ] ?? array();

			// Normalise to array (SAML attributes can be string or array).
			if ( ! is_array( $attr_values ) ) {
				$attr_values = array( $attr_values );
			}

			foreach ( $attr_values as $attr_value ) {
				if ( $this->condition_matches( (string) $attr_value, $condition, $value ) ) {
					return true;
				}
			}
			return false;
		}

		return false;
	}

	/**
	 * Evaluate a condition against a subject value.
	 *
	 * @since 1.1.0
	 *
	 * @param string $subject   The value to test.
	 * @param string $condition The condition type.
	 * @param string $pattern   The pattern to match against.
	 *
	 * @return bool Whether the condition is satisfied.
	 */
	private function condition_matches( string $subject, string $condition, string $pattern ): bool {
		switch ( $condition ) {
			case 'equals':
				return 0 === strcasecmp( $subject, $pattern );

			case 'contains':
				return false !== stripos( $subject, $pattern );

			case 'regex':
				// Suppress errors from invalid patterns.
				// Limit backtracking to prevent ReDoS from catastrophic patterns.
				// ini_set may sit in the host's disable_functions — on PHP 8 a
				// disabled function is UNDEFINED and calling it would fatal
				// the SAML login redirect, so existence-check first (WP core
				// guards its own ini_set calls the same way); on such hosts
				// the regex runs at the host's own limit.
				$can_tune   = function_exists( 'ini_get' ) && function_exists( 'ini_set' );
				$prev_limit = $can_tune ? ini_get( 'pcre.backtrack_limit' ) : false;
				if ( $can_tune ) {
					ini_set( 'pcre.backtrack_limit', 10000 ); // phpcs:ignore WordPress.PHP.IniSet.Risky, Squiz.PHP.DiscouragedFunctions.Discouraged -- ReDoS hardening before user-supplied regex; reverted immediately after.
				}
				$result = (bool) @preg_match( $pattern, $subject );
				if ( $can_tune ) {
					ini_set( 'pcre.backtrack_limit', $prev_limit ); // phpcs:ignore WordPress.PHP.IniSet.Risky, Squiz.PHP.DiscouragedFunctions.Discouraged -- restore prior limit.
				}
				return $result;

			default:
				return false;
		}
	}

	/**
	 * Resolve a redirect URL — convert relative to absolute.
	 *
	 * @since 1.1.0
	 *
	 * @param string $url The raw redirect URL.
	 *
	 * @return string Resolved and validated URL.
	 */
	private function resolve_url( string $url ): string {
		if ( empty( $url ) ) {
			return '';
		}

		// Relative URLs starting with / are resolved against home_url.
		if ( 0 === strpos( $url, '/' ) ) {
			$url = home_url( $url );
		}

		// Validate redirect to prevent open redirect to external domains.
		return wp_validate_redirect( $url, home_url( '/' ) );
	}

	/*
	|----------------------------------------------------------------------
	| CRUD
	|----------------------------------------------------------------------
	*/

	/**
	 * Retrieve redirect rules for an IdP.
	 *
	 * @since 1.1.0
	 *
	 * @param string $idp_slug The IdP slug.
	 *
	 * @return array Ordered array of rule arrays.
	 */
	public static function get_rules( string $idp_slug ): array {
		$rules = get_option( 'oasso_redirect_rules_' . sanitize_key( $idp_slug ), array() );
		return is_array( $rules ) ? $rules : array();
	}

	/**
	 * Save redirect rules for an IdP.
	 *
	 * @since 1.1.0
	 *
	 * @param string $idp_slug The IdP slug.
	 * @param array  $rules    Ordered array of rule arrays.
	 *
	 * @return void
	 */
	public static function save_rules( string $idp_slug, array $rules ): void {
		update_option( 'oasso_redirect_rules_' . sanitize_key( $idp_slug ), $rules );
	}

	/**
	 * Retrieve the default redirect URL for an IdP.
	 *
	 * @since 1.1.0
	 *
	 * @param string $idp_slug The IdP slug.
	 *
	 * @return string Default redirect URL (empty if not set).
	 */
	public static function get_default_url( string $idp_slug ): string {
		return (string) get_option( 'oasso_redirect_default_' . sanitize_key( $idp_slug ), '' );
	}

	/**
	 * Save the default redirect URL for an IdP.
	 *
	 * @since 1.1.0
	 *
	 * @param string $idp_slug The IdP slug.
	 * @param string $url      Default redirect URL.
	 *
	 * @return void
	 */
	public static function save_default_url( string $idp_slug, string $url ): void {
		update_option( 'oasso_redirect_default_' . sanitize_key( $idp_slug ), esc_url_raw( $url ) );
	}

	/**
	 * Delete redirect data for an IdP (called on IdP deletion).
	 *
	 * @since 1.1.0
	 *
	 * @param string $idp_slug The IdP slug.
	 *
	 * @return void
	 */
	public static function delete_for_idp( string $idp_slug ): void {
		$slug = sanitize_key( $idp_slug );
		delete_option( 'oasso_redirect_rules_' . $slug );
		delete_option( 'oasso_redirect_default_' . $slug );
	}

	/**
	 * Sanitize and validate a rules array from form input.
	 *
	 * @since 1.1.0
	 *
	 * @param array $raw_rules Raw rule data from $_POST.
	 *
	 * @return array Sanitized rules array. Invalid rules are dropped.
	 */
	public static function sanitize_rules( array $raw_rules ): array {
		$clean = array();

		foreach ( $raw_rules as $rule ) {
			$match_on  = isset( $rule['match_on'] ) ? sanitize_key( $rule['match_on'] ) : '';
			$condition = isset( $rule['condition'] ) ? sanitize_key( $rule['condition'] ) : '';
			$value     = isset( $rule['value'] ) ? sanitize_text_field( $rule['value'] ) : '';
			$attribute = isset( $rule['attribute'] ) ? sanitize_text_field( $rule['attribute'] ) : '';

			// Handle redirect — allow relative paths starting with /.
			$raw_redirect = isset( $rule['redirect'] ) ? sanitize_text_field( $rule['redirect'] ) : '';
			if ( 0 === strpos( $raw_redirect, '/' ) ) {
				$redirect = $raw_redirect;
			} else {
				$redirect = esc_url_raw( $raw_redirect );
			}

			// Skip invalid rules.
			if ( ! in_array( $match_on, self::VALID_MATCH_ON, true ) ) {
				continue;
			}
			if ( ! in_array( $condition, self::VALID_CONDITIONS, true ) ) {
				continue;
			}
			if ( empty( $value ) || empty( $redirect ) ) {
				continue;
			}

			// Validate regex patterns.
			if ( 'regex' === $condition && false === @preg_match( $value, '' ) ) {
				continue;
			}

			$clean[] = array(
				'match_on'  => $match_on,
				'attribute' => $attribute,
				'condition' => $condition,
				'value'     => $value,
				'redirect'  => $redirect,
			);
		}

		return $clean;
	}
}
