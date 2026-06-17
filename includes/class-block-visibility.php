<?php
/**
 * Block Visibility Module.
 *
 * Allows site editors to control the visibility of individual Gutenberg
 * blocks based on a visitor's WordPress role or SSO login status. Adds a
 * sidebar panel in the block editor and filters block output on the front end.
 *
 * @package OpenAccessSSO
 * @since   1.2.0
 */

namespace OpenAccessSSO; // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedNamespaceFound -- OpenAccessSSO is the plugin's unique namespace (a valid prefix per the WP plugin guidelines).

// Prevent direct access.
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Class Block_Visibility
 *
 * Implements per-block visibility rules via Gutenberg block attributes. The
 * editor panel lets authors choose which roles may see a block, require SSO
 * login, and configure the fallback output (remove or show a message).
 *
 * @since 1.2.0
 */
class Block_Visibility implements Module_Interface {

	/*
	|----------------------------------------------------------------------
	| Module Interface
	|----------------------------------------------------------------------
	*/

	/**
	 * Initialise the module by registering WordPress hooks.
	 *
	 * Registers the render_block filter, the block editor asset enqueue
	 * action, and the front-end style enqueue action.
	 *
	 * @since 1.2.0
	 *
	 * @return void
	 */
	public function init(): void {
		add_filter( 'render_block', array( $this, 'filter_block_render' ), 10, 2 );
		add_action( 'enqueue_block_editor_assets', array( $this, 'enqueue_editor_assets' ) );
		add_action( 'wp_enqueue_scripts', array( $this, 'enqueue_front_styles' ) );
	}

	/**
	 * Check whether the module can run in the current environment.
	 *
	 * Requires the block editor API introduced in WordPress 5.0. Returns
	 * false on legacy setups where register_block_type() is unavailable.
	 *
	 * @since 1.2.0
	 *
	 * @return bool True when the block editor API is present.
	 */
	public function is_available(): bool {
		return function_exists( 'register_block_type' );
	}

	/**
	 * Return the unique slug for this module.
	 *
	 * @since 1.2.0
	 *
	 * @return string Module slug.
	 */
	public function get_slug(): string {
		return 'block_visibility';
	}

	/*
	|----------------------------------------------------------------------
	| Block Render Filter
	|----------------------------------------------------------------------
	*/

	/**
	 * Conditionally hide or show a block based on its oasVisibility attribute.
	 *
	 * Called for every block on the front end via the render_block filter.
	 * If the block has no visibility settings, or the settings are empty,
	 * the original content is returned unchanged. Otherwise, the current
	 * user's roles and SSO status are evaluated against the restrictions.
	 *
	 * @since 1.2.0
	 *
	 * @param string $block_content The rendered HTML for the block.
	 * @param array  $block         The full block data array, including 'attrs'.
	 *
	 * @return string The original block content, the hidden-message markup,
	 *                or an empty string, depending on the visibility rules.
	 */
	public function filter_block_render( string $block_content, array $block ): string {
		$visibility = $block['attrs']['oasVisibility'] ?? array();

		// No visibility settings — pass through unchanged.
		if ( empty( $visibility ) ) {
			return $block_content;
		}

		$roles       = $visibility['roles'] ?? array();
		$require_sso = ! empty( $visibility['requireSSO'] );

		// Nothing is restricted — pass through unchanged.
		if ( empty( $roles ) && ! $require_sso ) {
			return $block_content;
		}

		// Honour bypass methods (OASSO_BYPASS constant, signed cookie, ?oasso_bypass_key).
		if ( oasso_is_bypass_active() ) {
			return $block_content;
		}

		// Administrators always see all blocks.
		if ( is_user_logged_in() && current_user_can( 'manage_options' ) ) {
			return $block_content;
		}

		// Logged-out users can never satisfy role or SSO checks.
		if ( ! is_user_logged_in() ) {
			return $this->get_hidden_output( $visibility );
		}

		$user = wp_get_current_user();

		// SSO check: user must have the oasso_idp user meta key.
		if ( $require_sso ) {
			$idp_meta = get_user_meta( $user->ID, 'oasso_idp', true );
			if ( empty( $idp_meta ) ) {
				return $this->get_hidden_output( $visibility );
			}
		}

		// Role check: user must have at least one of the required roles.
		if ( ! empty( $roles ) ) {
			$user_roles    = (array) $user->roles;
			$has_role      = ! empty( array_intersect( $roles, $user_roles ) );

			if ( ! $has_role ) {
				return $this->get_hidden_output( $visibility );
			}
		}

		return $block_content;
	}

	/**
	 * Return the fallback output for a hidden block.
	 *
	 * When the whenHidden attribute is set to 'message', this method returns
	 * a styled container with the author's custom message (or a default). In
	 * all other cases (i.e. 'remove') it returns an empty string so the block
	 * leaves no markup at all.
	 *
	 * @since 1.2.0
	 *
	 * @param array $visibility The oasVisibility attribute array from the block.
	 *
	 * @return string HTML string or empty string.
	 */
	private function get_hidden_output( array $visibility ): string {
		$when_hidden = $visibility['whenHidden'] ?? 'remove';

		if ( 'message' !== $when_hidden ) {
			return '';
		}

		$message = ! empty( $visibility['hiddenMessage'] )
			? $visibility['hiddenMessage']
			: __( 'This content is restricted.', 'open-access-sso' );

		return '<div class="oasso-restricted-block">' . esc_html( $message ) . '</div>';
	}

	/*
	|----------------------------------------------------------------------
	| Asset Enqueueing
	|----------------------------------------------------------------------
	*/

	/**
	 * Enqueue the block editor sidebar JS and pass role data to it.
	 *
	 * Called on the enqueue_block_editor_assets action. Registers and
	 * enqueues the Gutenberg sidebar script with all WordPress block editor
	 * dependencies, then localises the available role list so the JS panel
	 * can render role checkboxes without a REST call.
	 *
	 * @since 1.2.0
	 *
	 * @return void
	 */
	public function enqueue_editor_assets(): void {
		$script_url = oasso_plugin_url( 'admin/assets/js/oasso-block-visibility.js' );

		wp_enqueue_script(
			'oasso-block-visibility',
			$script_url,
			array(
				'wp-blocks',
				'wp-block-editor',
				'wp-components',
				'wp-compose',
				'wp-element',
				'wp-data',
			),
			OASSO_VERSION,
			true
		);

		// Build a flat [{slug, name}] array for the JS side.
		$raw_roles = wp_roles()->get_names();
		$roles     = array();

		foreach ( $raw_roles as $slug => $name ) {
			$roles[] = array(
				'slug' => $slug,
				'name' => translate_user_role( $name ),
			);
		}

		wp_localize_script(
			'oasso-block-visibility',
			'oassoBlockVisibility',
			array(
				'roles' => $roles,
			)
		);
	}

	/**
	 * Enqueue the front-end stylesheet for restricted-block messages.
	 *
	 * Only needed on the front end; the editor has its own indicator style
	 * in the admin stylesheet.
	 *
	 * @since 1.2.0
	 *
	 * @return void
	 */
	public function enqueue_front_styles(): void {
		wp_enqueue_style(
			'oasso-blocks',
			oasso_plugin_url( 'public/assets/css/oasso-blocks.css' ),
			array(),
			OASSO_VERSION
		);
	}
}
