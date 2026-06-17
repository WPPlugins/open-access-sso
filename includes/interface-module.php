<?php
/**
 * Module Interface.
 *
 * Every toggleable feature module (Role Mapping, Page Restriction,
 * WooCommerce Bridge, etc.) must implement this interface so the main
 * plugin orchestrator can discover, enable, and initialise modules
 * in a uniform way.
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
 * Interface Module_Interface
 *
 * Contract that all optional plugin modules must satisfy.
 *
 * @since 1.0.0
 */
interface Module_Interface {

	/**
	 * Initialise the module.
	 *
	 * Called by the plugin orchestrator when the module is active.
	 * Implementations should register hooks, filters, shortcodes, and
	 * any other WordPress integrations here.
	 *
	 * @since 1.0.0
	 *
	 * @return void
	 */
	public function init(): void;

	/**
	 * Check whether the module can run in the current environment.
	 *
	 * For example, the WooCommerce bridge should return false when
	 * WooCommerce is not installed or activated.
	 *
	 * @since 1.0.0
	 *
	 * @return bool True if all prerequisites are met, false otherwise.
	 */
	public function is_available(): bool;

	/**
	 * Return the unique slug that identifies this module.
	 *
	 * The slug is used as the key in the `enabled_modules` setting
	 * array and as a prefix for module-specific options.
	 *
	 * @since 1.0.0
	 *
	 * @return string URL-safe module slug (e.g. 'role_mapping').
	 */
	public function get_slug(): string;
}
