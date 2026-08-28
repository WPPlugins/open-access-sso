<?php
/**
 * Centralised Hook Dispatch — the SINGLE source of truth for all plugin hooks.
 *
 * No other class in Open Access SSO fires hooks directly. Every action and
 * filter passes through this class so that:
 *
 *  1. Hook names and parameter signatures are documented in one place.
 *  2. Renaming or deprecation can be managed centrally.
 *  3. Third-party developers have a stable, versioned contract to code against.
 *
 * **Rules (see CLAUDE.md § Hook API):**
 *  - Always pass `$idp_slug` (string) AND `$idp_config` (array) as separate params.
 *  - Never rename hooks. Deprecate with `_deprecated_hook` for ≥ 2 major versions.
 *  - Document every hook with `@since` version tags.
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
 * Class Hook_API
 *
 * Static facade that wraps every public action and filter fired by the plugin.
 *
 * @since 1.0.0
 */
class Hook_API {
	/*
	|----------------------------------------------------------------------
	| Actions
	|----------------------------------------------------------------------
	*/

	/**
	 * Fire the pre-login action.
	 *
	 * Triggered after SAML attributes have been parsed and validated but
	 * before any user creation, lookup, or login takes place. Use this
	 * hook to inspect or log incoming SAML data, or to short-circuit
	 * the login flow by throwing an exception.
	 *
	 * @since 1.0.0
	 *
	 * @param array  $saml_attributes Parsed SAML assertion attributes.
	 * @param string $idp_slug        Slug of the Identity Provider.
	 * @param array  $idp_config      Full IdP configuration array.
	 *
	 * @return void
	 */
	public static function fire_pre_login( array $saml_attributes, string $idp_slug, array $idp_config ): void {
		/**
		 * Fires after SAML attributes are parsed, before user creation/login.
		 *
		 * @since 1.0.0
		 *
		 * @param array  $saml_attributes Parsed SAML assertion attributes.
		 * @param string $idp_slug        Slug of the Identity Provider.
		 * @param array  $idp_config      Full IdP configuration array.
		 */
		do_action( 'oasso_pre_login', $saml_attributes, $idp_slug, $idp_config );
	}

	/**
	 * Fire the role-resolved action.
	 *
	 * Triggered after the role-mapping engine has determined which
	 * WordPress roles the user should receive, but before those roles
	 * are actually applied. Listeners may log the decision or perform
	 * side-effects (e.g. syncing to an external directory).
	 *
	 * @since 1.0.0
	 *
	 * @param \WP_User $user            The WordPress user object.
	 * @param array    $saml_attributes Parsed SAML assertion attributes.
	 * @param array    $resolved_roles  Roles determined by the mapping engine.
	 * @param string   $idp_slug        Slug of the Identity Provider.
	 * @param array    $idp_config      Full IdP configuration array.
	 *
	 * @return void
	 */
	public static function fire_role_resolved( \WP_User $user, array $saml_attributes, array $resolved_roles, string $idp_slug, array $idp_config ): void {
		/**
		 * Fires after role resolution, before roles are applied to the user.
		 *
		 * @since 1.0.0
		 *
		 * @param \WP_User $user            The WordPress user object.
		 * @param array    $saml_attributes Parsed SAML assertion attributes.
		 * @param array    $resolved_roles  Roles determined by the mapping engine.
		 * @param string   $idp_slug        Slug of the Identity Provider.
		 * @param array    $idp_config      Full IdP configuration array.
		 */
		do_action( 'oasso_role_resolved', $user, $saml_attributes, $resolved_roles, $idp_slug, $idp_config );
	}

	/**
	 * Fire the post-login action.
	 *
	 * Triggered after the user has been authenticated and logged into
	 * WordPress. Use this hook for post-login redirects, audit logging,
	 * or syncing data to third-party services.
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
	public static function fire_post_login( \WP_User $user, array $saml_attributes, bool $is_new_user, string $idp_slug, array $idp_config ): void {
		/**
		 * Fires after the user is logged in via SAML SSO.
		 *
		 * @since 1.0.0
		 *
		 * @param \WP_User $user            The WordPress user object.
		 * @param array    $saml_attributes Parsed SAML assertion attributes.
		 * @param bool     $is_new_user     True if the user account was just created.
		 * @param string   $idp_slug        Slug of the Identity Provider.
		 * @param array    $idp_config      Full IdP configuration array.
		 */
		do_action( 'oasso_post_login', $user, $saml_attributes, $is_new_user, $idp_slug, $idp_config );
	}

	/**
	 * Fire the login-failed action.
	 *
	 * Triggered when a SAML response fails validation during the ACS
	 * handler. Use this hook for audit logging of failed SSO attempts.
	 *
	 * @since 1.1.0
	 *
	 * @param string $error_message Human-readable description of the failure.
	 * @param string $idp_slug      Slug of the Identity Provider (may be empty if unknown).
	 * @param array  $idp_config    Full IdP configuration array (may be empty if unknown).
	 *
	 * @return void
	 */
	public static function fire_login_failed( string $error_message, string $idp_slug, array $idp_config ): void {
		/**
		 * Fires when a SAML SSO login attempt fails validation.
		 *
		 * @since 1.1.0
		 *
		 * @param string $error_message Human-readable description of the failure.
		 * @param string $idp_slug      Slug of the Identity Provider (may be empty if unknown).
		 * @param array  $idp_config    Full IdP configuration array (may be empty if unknown).
		 */
		do_action( 'oasso_login_failed', $error_message, $idp_slug, $idp_config );
	}

	/**
	 * Fire the cert-rotation-blocked action.
	 *
	 * Triggered when certificate pinning vetoes an unattended rotation
	 * (auto-trust or grace-period promotion) for a pinned IdP. Use this
	 * hook for audit logging or external alerting.
	 *
	 * @since 2.3.0
	 *
	 * @param string $idp_slug         Slug of the Identity Provider.
	 * @param array  $idp_config       Full IdP configuration array.
	 * @param array  $new_fingerprints SHA-256 fingerprints of the blocked certificate(s).
	 *
	 * @return void
	 */
	public static function fire_cert_rotation_blocked( string $idp_slug, array $idp_config, array $new_fingerprints ): void {
		/**
		 * Fires when certificate pinning blocks an unattended certificate rotation.
		 *
		 * @since 2.3.0
		 *
		 * @param string $idp_slug         Slug of the Identity Provider.
		 * @param array  $idp_config       Full IdP configuration array.
		 * @param array  $new_fingerprints SHA-256 fingerprints of the blocked certificate(s).
		 */
		do_action( 'oasso_cert_rotation_blocked', $idp_slug, $idp_config, $new_fingerprints );
	}

	/**
	 * Fire the cert-pin-changed action.
	 *
	 * Triggered when an explicit admin action moves the certificate-pin
	 * anchor: saving the IdP form, approving a pending certificate, or
	 * re-importing metadata. Use for audit logging of trust changes.
	 *
	 * @since 2.3.0
	 *
	 * @param string $idp_slug        Slug of the Identity Provider.
	 * @param array  $idp_config      Full IdP configuration array (post-save).
	 * @param string $old_fingerprint Previous pin anchor ('' if none).
	 * @param string $new_fingerprint New pin anchor ('' if unpinned).
	 *
	 * @return void
	 */
	public static function fire_cert_pin_changed( string $idp_slug, array $idp_config, string $old_fingerprint, string $new_fingerprint ): void {
		/**
		 * Fires when an explicit admin action changes the certificate-pin anchor.
		 *
		 * @since 2.3.0
		 *
		 * @param string $idp_slug        Slug of the Identity Provider.
		 * @param array  $idp_config      Full IdP configuration array (post-save).
		 * @param string $old_fingerprint Previous pin anchor ('' if none).
		 * @param string $new_fingerprint New pin anchor ('' if unpinned).
		 */
		do_action( 'oasso_cert_pin_changed', $idp_slug, $idp_config, $old_fingerprint, $new_fingerprint );
	}

	/**
	 * Fire the media-relocated action.
	 *
	 * Triggered after a protected attachment's files were physically
	 * relocated off the public uploads path into the plugin's private
	 * directory. Use this hook for audit logging or cache invalidation.
	 *
	 * @since 2.4.0
	 *
	 * @param int $attachment_id The attachment post ID.
	 *
	 * @return void
	 */
	public static function fire_media_relocated( int $attachment_id ): void {
		/**
		 * Fires after a protected attachment's files were physically relocated
		 * off the public uploads path into the plugin's private directory.
		 *
		 * @since 2.4.0
		 *
		 * @param int $attachment_id The attachment post ID.
		 */
		do_action( 'oasso_media_relocated', $attachment_id );
	}

	/**
	 * Fire the media-restored action.
	 *
	 * Triggered after a relocated attachment's files were restored to their
	 * original public uploads path. Use this hook for audit logging or
	 * cache invalidation.
	 *
	 * @since 2.4.0
	 *
	 * @param int $attachment_id The attachment post ID.
	 *
	 * @return void
	 */
	public static function fire_media_restored( int $attachment_id ): void {
		/**
		 * Fires after a relocated attachment's files were restored to their
		 * original public uploads path.
		 *
		 * @since 2.4.0
		 *
		 * @param int $attachment_id The attachment post ID.
		 */
		do_action( 'oasso_media_restored', $attachment_id );
	}

	/*
	|----------------------------------------------------------------------
	| Filters
	|----------------------------------------------------------------------
	*/

	/**
	 * Filter the resolved roles before they are applied to the user.
	 *
	 * Allows third-party code to add, remove, or replace roles that the
	 * mapping engine determined for the current login.
	 *
	 * @since 1.0.0
	 *
	 * @param array    $resolved_roles  Roles determined by the mapping engine.
	 * @param \WP_User $user            The WordPress user object.
	 * @param array    $saml_attributes Parsed SAML assertion attributes.
	 * @param string   $idp_slug        Slug of the Identity Provider.
	 * @param array    $idp_config      Full IdP configuration array.
	 *
	 * @return array Filtered array of WordPress role slugs.
	 */
	public static function filter_roles( array $resolved_roles, \WP_User $user, array $saml_attributes, string $idp_slug, array $idp_config ): array {
		/**
		 * Filters the resolved roles before they are applied to the user.
		 *
		 * @since 1.0.0
		 *
		 * @param array    $resolved_roles  Roles determined by the mapping engine.
		 * @param \WP_User $user            The WordPress user object.
		 * @param array    $saml_attributes Parsed SAML assertion attributes.
		 * @param string   $idp_slug        Slug of the Identity Provider.
		 * @param array    $idp_config      Full IdP configuration array.
		 */
		return (array) apply_filters( 'oasso_filter_roles', $resolved_roles, $user, $saml_attributes, $idp_slug, $idp_config );
	}

	/**
	 * Filter the mapped attributes before they are applied to the user profile.
	 *
	 * Allows third-party code to modify, add, or remove attribute values
	 * that will be written to WordPress user fields and user meta.
	 *
	 * @since 1.0.0
	 *
	 * @param array  $mapped_attributes Key-value pairs of WP fields to SAML values.
	 * @param array  $saml_attributes   Raw parsed SAML assertion attributes.
	 * @param string $idp_slug          Slug of the Identity Provider.
	 *
	 * @return array Filtered attribute map.
	 */
	public static function filter_attributes( array $mapped_attributes, array $saml_attributes, string $idp_slug, array $idp_config = array() ): array {
		/**
		 * Filters the attribute map before it is applied to the user profile.
		 *
		 * @since 1.0.0
		 * @since 1.4.8 Added $idp_config parameter.
		 *
		 * @param array  $mapped_attributes Key-value pairs of WP fields to SAML values.
		 * @param array  $saml_attributes   Raw parsed SAML assertion attributes.
		 * @param string $idp_slug          Slug of the Identity Provider.
		 * @param array  $idp_config        Full IdP configuration array.
		 */
		return (array) apply_filters( 'oasso_filter_attributes', $mapped_attributes, $saml_attributes, $idp_slug, $idp_config );
	}

	/**
	 * Filter whether a user should be allowed to log in.
	 *
	 * Return false to deny login. The `$user` parameter may be null when
	 * no existing WordPress account was found for the SAML subject.
	 *
	 * @since 1.0.0
	 *
	 * @param bool          $allow           Whether the login is currently allowed.
	 * @param \WP_User|null $user            The WordPress user, or null if not yet created.
	 * @param array         $saml_attributes Parsed SAML assertion attributes.
	 * @param string        $idp_slug        Slug of the Identity Provider.
	 *
	 * @return bool True to allow login, false to deny.
	 */
	public static function filter_allow_login( bool $allow, $user, array $saml_attributes, string $idp_slug, array $idp_config = array() ): bool {
		/**
		 * Filters whether the current SAML user should be allowed to log in.
		 *
		 * @since 1.0.0
		 * @since 1.4.8 Added $idp_config parameter.
		 *
		 * @param bool          $allow           Whether the login is currently allowed.
		 * @param \WP_User|null $user            The WordPress user, or null if not yet created.
		 * @param array         $saml_attributes Parsed SAML assertion attributes.
		 * @param string        $idp_slug        Slug of the Identity Provider.
		 * @param array         $idp_config      Full IdP configuration array.
		 */
		return (bool) apply_filters( 'oasso_allow_login', $allow, $user, $saml_attributes, $idp_slug, $idp_config );
	}

	/**
	 * Filter the post-login redirect URL.
	 *
	 * Allows modules and third-party code to override where the user is
	 * sent after a successful SSO login. The Redirect_Rules module hooks
	 * this filter at priority 10 to apply per-IdP redirect rules.
	 *
	 * @since 1.1.0
	 *
	 * @param string   $redirect_url    The current redirect URL.
	 * @param \WP_User $user            The authenticated WordPress user.
	 * @param array    $saml_attributes Parsed SAML assertion attributes.
	 * @param string   $idp_slug        Slug of the Identity Provider.
	 * @param array    $idp_config      Full IdP configuration array.
	 *
	 * @return string The URL to redirect to after login.
	 */
	public static function filter_redirect_url( string $redirect_url, \WP_User $user, array $saml_attributes, string $idp_slug, array $idp_config ): string {
		/**
		 * Filters the post-login redirect URL after SSO authentication.
		 *
		 * @since 1.1.0
		 *
		 * @param string   $redirect_url    The current redirect URL.
		 * @param \WP_User $user            The authenticated WordPress user.
		 * @param array    $saml_attributes Parsed SAML assertion attributes.
		 * @param string   $idp_slug        Slug of the Identity Provider.
		 * @param array    $idp_config      Full IdP configuration array.
		 */
		return (string) apply_filters( 'oasso_filter_redirect_url', $redirect_url, $user, $saml_attributes, $idp_slug, $idp_config );
	}

	/**
	 * Filter: oasso_assertion_max_age
	 *
	 * Overrides the maximum accepted assertion age, in seconds, for one IdP.
	 * Applied in {@see \OpenAccessSSO\SAML_SP::resolve_assertion_bound()}. Return 0 to
	 * disable the freshness check for that IdP. The value is passed through absint(),
	 * so a negative return cannot disable the check by accident.
	 *
	 * Documented here rather than wrapped in a static method because it is applied
	 * inside the response-validation path, where the SP already holds the IdP config.
	 *
	 * @since 2.6.0
	 *
	 * @param int    $seconds    Bound in seconds; 0 disables the check.
	 * @param string $idp_slug   Slug of the Identity Provider.
	 * @param array  $idp_config Full IdP configuration array.
	 *
	 * Filter: oasso_assertion_max_lifetime
	 *
	 * Overrides the maximum accepted declared assertion lifetime, in seconds, measured
	 * from the assertion's IssueInstant, for one IdP. Applied in the same place and
	 * sanitised the same way. Return 0 to disable the cap for that IdP.
	 *
	 * @since 2.6.0
	 *
	 * @param int    $seconds    Bound in seconds; 0 disables the check.
	 * @param string $idp_slug   Slug of the Identity Provider.
	 * @param array  $idp_config Full IdP configuration array.
	 *
	 * Filter: oasso_require_single_use_session_key
	 *
	 * Whether a wrapped SAML session key must be single-use. Applied in
	 * {@see \OpenAccessSSO\SAML_SP::consume_wrapped_key()}, before the RSA unwrap.
	 * Returning false reopens the decryption oracle for that IdP: single use is what
	 * caps an adaptive-ciphertext attack at one query. An IdP that reuses a wrapped
	 * session key across responses is broken; this exists so a conforming IdP can never
	 * be locked out, not because any known IdP needs it.
	 *
	 * @since 2.7.0
	 *
	 * @param bool   $required   Whether to enforce single use. Default true.
	 * @param string $idp_slug   Slug of the Identity Provider.
	 * @param array  $idp_config Full IdP configuration array.
	 *
	 * Filter: oasso_require_signed_response_for_encrypted
	 *
	 * Whether a verified Response-level signature is required before an encrypted
	 * assertion is decrypted. Applied in
	 * {@see \OpenAccessSSO\SAML_SP::assert_response_signature_for_encrypted()}. Default
	 * comes from the `require_signed_response_for_encrypted` setting (off). Enabling it
	 * for an IdP that signs only the assertion breaks every login for that IdP.
	 *
	 * @since 2.7.0
	 *
	 * @param bool   $required   Whether a verified Response signature is required.
	 * @param string $idp_slug   Slug of the Identity Provider.
	 * @param array  $idp_config Full IdP configuration array.
	 *
	 * Filter: oasso_saml_failure_min_ms
	 *
	 * Minimum duration of a failed ACS request, in milliseconds. Applied in
	 * {@see \OpenAccessSSO\Login_Handler::resolve_failure_floor_ms()} and passed through
	 * absint(). 0 disables. Fires with an empty slug and an empty config on the exit
	 * taken when no SAML Response was posted at all, because no IdP has been resolved at
	 * that point.
	 *
	 * @since 2.7.0
	 *
	 * @param int    $floor_ms   Minimum duration in milliseconds; 0 disables.
	 * @param string $idp_slug   Slug of the Identity Provider, '' when unresolved.
	 * @param array  $idp_config Full IdP configuration array, empty when unresolved.
	 */
}
