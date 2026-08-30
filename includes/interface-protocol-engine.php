<?php
/**
 * Protocol engine contract.
 *
 * Implemented once per authentication protocol. The contracts below are
 * read off the shapes SAML_SP already returned before this interface
 * existed, so neither engine is contorted to fit the other.
 *
 * @package OpenAccessSSO
 * @since   3.0.0
 */

namespace OpenAccessSSO; // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedNamespaceFound -- OpenAccessSSO is the plugin's unique namespace.

// Prevent direct access.
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Interface Protocol_Engine
 *
 * @since 3.0.0
 */
interface Protocol_Engine {

	/**
	 * Protocol identifier, matching the IdP config `protocol` key.
	 *
	 * @since 3.0.0
	 *
	 * @return string 'saml' or 'oidc'.
	 */
	public function get_protocol(): string;

	/**
	 * The GET parameter that routes an inbound callback to this engine.
	 *
	 * @since 3.0.0
	 *
	 * @return string e.g. 'oasso_acs' or 'oasso_oidc_cb'.
	 */
	public function get_callback_query_var(): string;

	/**
	 * Determine which configured IdP a callback belongs to.
	 *
	 * Protocol-specific: SAML reads the response Issuer, OIDC reads the
	 * stored transaction. Kept on the engine so Login_Handler needs no
	 * per-protocol branch.
	 *
	 * @since 3.0.0
	 *
	 * @param array $request Normalised request parameters.
	 *
	 * @return string The IdP slug, or '' when it cannot be determined.
	 */
	public function resolve_idp_from_callback( array $request ): string;

	/**
	 * Build the outbound authentication request.
	 *
	 * @since 3.0.0
	 *
	 * @param string $idp_slug    Target IdP slug.
	 * @param string $relay_state URL to return to after login.
	 *
	 * @return array {
	 *     @type string $binding    'redirect' or 'post'.
	 *     @type string $url        Redirect URL (redirect binding).
	 *     @type string $form       Auto-submit HTML form (post binding).
	 *     @type string $request_id The request identifier, for replay tracking.
	 * }
	 *
	 * @throws \RuntimeException If the IdP configuration is unusable.
	 */
	public function start_login( string $idp_slug, string $relay_state = '' ): array;

	/**
	 * Validate an inbound authentication response.
	 *
	 * @since 3.0.0
	 *
	 * @param string $idp_slug Issuing IdP slug.
	 * @param array  $request  Normalised request parameters.
	 *
	 * @return array {
	 *     @type string $name_id        Subject identifier.
	 *     @type string $name_id_format Format URI, or a protocol-specific marker.
	 *     @type string $session_index  IdP session identifier, or ''.
	 *     @type array  $attributes     Attribute/claim map, values as arrays or scalars.
	 *     @type string $in_response_to The request this answers, or ''.
	 * }
	 *
	 * @throws \RuntimeException If validation fails for any reason.
	 */
	public function complete_login( string $idp_slug, array $request ): array;

	/**
	 * Build the outbound logout request.
	 *
	 * @since 3.0.0
	 *
	 * @param string $idp_slug Target IdP slug.
	 * @param array  $session  Session context (name_id, session_index, id_token, relay_state).
	 *
	 * @return array {
	 *     A redirect payload, in the same shape start_login() returns.
	 *
	 *     @type string $binding    'redirect' or 'post'.
	 *     @type string $url        Redirect URL (redirect binding).
	 *     @type string $form       Auto-submit HTML form (post binding).
	 *     @type string $request_id Request identifier, for protocols that
	 *                              correlate a logout response back to this
	 *                              request. OPTIONAL here — SAML does not
	 *                              set it, unlike on start_login().
	 * }
	 *     An implementation MAY instead return an EMPTY ARRAY to mean "this
	 *     provider offers no logout endpoint, so there is nowhere to send
	 *     the user". That is not an error — the site still ends its own
	 *     session locally.
	 *
	 *     The two engines differ here, and a caller must handle BOTH:
	 *     the OIDC engine returns an empty array when the OP publishes no
	 *     end_session_endpoint, whereas the SAML engine THROWS when the IdP
	 *     has no slo_url configured. Do not write a caller that assumes only
	 *     one of these can happen.
	 *
	 * @throws \RuntimeException If logout cannot be built for this provider —
	 *                           including, in the SAML engine, when the IdP
	 *                           has no Single Logout URL configured.
	 */
	public function start_logout( string $idp_slug, array $session ): array;

	/**
	 * Validate an inbound logout response.
	 *
	 * @since 3.0.0
	 *
	 * @param string $idp_slug Issuing IdP slug.
	 * @param array  $request  Normalised request parameters.
	 *
	 * @return bool True when the logout round trip completed.
	 */
	public function complete_logout( string $idp_slug, array $request ): bool;
}
