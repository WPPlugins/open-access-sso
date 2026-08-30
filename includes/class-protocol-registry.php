<?php
/**
 * Protocol engine registry.
 *
 * Lets Login_Handler route an inbound callback to the right engine
 * without a per-protocol conditional, so adding a protocol never edits
 * the routing code.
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
 * Class Protocol_Registry
 *
 * @since 3.0.0
 */
class Protocol_Registry {

	/**
	 * Registered engines, keyed by protocol identifier.
	 *
	 * @since 3.0.0
	 * @var array<string, Protocol_Engine>
	 */
	private static array $engines = array();

	/**
	 * Register an engine. Re-registering a protocol replaces it.
	 *
	 * @since 3.0.0
	 *
	 * @param Protocol_Engine $engine The engine.
	 *
	 * @return void
	 */
	public static function register( Protocol_Engine $engine ): void {
		self::$engines[ $engine->get_protocol() ] = $engine;
	}

	/**
	 * @since 3.0.0
	 *
	 * @param string $protocol Protocol identifier.
	 *
	 * @return Protocol_Engine|null
	 */
	public static function get( string $protocol ): ?Protocol_Engine {
		return self::$engines[ $protocol ] ?? null;
	}

	/**
	 * All registered engines, keyed by protocol.
	 *
	 * @since 3.0.0
	 *
	 * @return array<string, Protocol_Engine>
	 */
	public static function all(): array {
		return self::$engines;
	}

	/**
	 * Resolve the engine that owns an IdP.
	 *
	 * A config with no `protocol` key is SAML — that is what makes every
	 * pre-2.8.0 IdP correct with no migration.
	 *
	 * @since 3.0.0
	 *
	 * @param string $idp_slug The IdP slug.
	 *
	 * @return Protocol_Engine|null
	 */
	public static function for_idp( string $idp_slug ): ?Protocol_Engine {
		$config = oasso_get_idp_config( $idp_slug );

		if ( ! is_array( $config ) ) {
			return null;
		}

		$protocol = isset( $config['protocol'] ) && is_string( $config['protocol'] )
			? $config['protocol']
			: 'saml';

		return self::get( $protocol );
	}

	/**
	 * Resolve the engine an inbound callback belongs to.
	 *
	 * Matches the literal '1' rather than merely testing for presence,
	 * preserving the routing semantics handle_endpoints() has always had.
	 *
	 * A non-string value (e.g. `?oasso_acs[]=1`, which PHP parses into an
	 * array) is rejected outright rather than cast to string. This is an
	 * unauthenticated public endpoint, so letting a crafted request trigger
	 * a PHP "Array to string conversion" warning on every hit would let
	 * anyone spam the debug log for free; a type check fails closed just as
	 * surely, with no warning.
	 *
	 * @since 3.0.0
	 *
	 * @param array $request Request parameters (typically $_GET).
	 *
	 * @return Protocol_Engine|null
	 */
	public static function resolve_callback( array $request ): ?Protocol_Engine {
		foreach ( self::$engines as $engine ) {
			$var   = $engine->get_callback_query_var();
			$value = $request[ $var ] ?? null;

			if ( is_string( $value ) && '1' === $value ) {
				return $engine;
			}
		}

		return null;
	}

	/**
	 * Clear the registry. Test-only — engine registration happens once per
	 * request in production.
	 *
	 * @since 3.0.0
	 *
	 * @return void
	 */
	public static function reset(): void {
		self::$engines = array();
	}
}
