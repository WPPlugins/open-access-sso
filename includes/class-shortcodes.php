<?php
/**
 * Shortcodes Module.
 *
 * Registers the [oasso_restrict] and [oasso_login_button] shortcodes for
 * content restriction and SSO login buttons.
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
 * Class Shortcodes
 *
 * Provides shortcodes for restricting content by role/SSO status and
 * rendering SSO login buttons on the front end.
 *
 * @since 1.0.0
 */
class Shortcodes implements Module_Interface {

	/**
	 * Default message shown to unauthorised users.
	 *
	 * @since 1.0.0
	 * @var string
	 */
	private const DEFAULT_RESTRICT_MESSAGE = 'You do not have permission to view this content.';

	/**
	 * Default button text for the SSO login button.
	 *
	 * @since 1.0.0
	 * @var string
	 */
	private const DEFAULT_BUTTON_TEXT = 'Login with SSO';

	/**
	 * Initialise the module by registering shortcodes.
	 *
	 * @since 1.0.0
	 *
	 * @return void
	 */
	public function init(): void {
		add_shortcode( 'oasso_restrict', array( $this, 'render_restrict' ) );
		add_shortcode( 'oasso_login_button', array( $this, 'render_login_button' ) );
	}

	/**
	 * Check whether the module can run in the current environment.
	 *
	 * Shortcodes have no external dependencies and are always available.
	 *
	 * @since 1.0.0
	 *
	 * @return bool Always true.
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
		return 'shortcodes';
	}

	/*
	|----------------------------------------------------------------------
	| Shortcode: [oasso_restrict]
	|----------------------------------------------------------------------
	|
	| Usage:
	|   [oasso_restrict roles="editor,admin" message="Access denied"]
	|     Protected content here
	|   [/oasso_restrict]
	|
	| Attributes:
	|   roles    — Comma-separated list of roles (user needs at least one).
	|   sso_only — If "true", only users who logged in via SSO can see content.
	|   message  — Custom message shown to unauthorised users.
	|
	*/

	/**
	 * Render the [oasso_restrict] shortcode.
	 *
	 * @since 1.0.0
	 *
	 * @param array|string $atts    Shortcode attributes.
	 * @param string|null  $content Enclosed content.
	 *
	 * @return string HTML output.
	 */
	public function render_restrict( $atts, $content = null ): string {
		$atts = shortcode_atts(
			array(
				'roles'    => '',
				'sso_only' => 'false',
				'message'  => self::DEFAULT_RESTRICT_MESSAGE,
			),
			$atts,
			'oasso_restrict'
		);

		$message  = wp_kses_post( $atts['message'] );
		$sso_only = filter_var( $atts['sso_only'], FILTER_VALIDATE_BOOLEAN );

		// Honour bypass methods (OASSO_BYPASS constant, signed cookie, ?oasso_bypass_key).
		if ( oasso_is_bypass_active() ) {
			return wp_kses_post( do_shortcode( $content ) );
		}

		// User must be logged in.
		if ( ! is_user_logged_in() ) {
			return $this->wrap_message( $message );
		}

		$user    = wp_get_current_user();
		$user_id = $user->ID;

		// If sso_only is set, verify the user logged in via SSO.
		if ( $sso_only ) {
			$idp = get_user_meta( $user_id, 'oasso_idp', true );

			if ( empty( $idp ) ) {
				return $this->wrap_message( $message );
			}
		}

		// If roles are specified, check that the user has at least one.
		if ( ! empty( $atts['roles'] ) ) {
			$required_roles = array_map( 'trim', explode( ',', $atts['roles'] ) );
			$required_roles = array_filter( $required_roles );

			if ( ! empty( $required_roles ) ) {
				$has_role = false;

				foreach ( $required_roles as $role ) {
					if ( in_array( $role, $user->roles, true ) ) {
						$has_role = true;
						break;
					}
				}

				if ( ! $has_role ) {
					return $this->wrap_message( $message );
				}
			}
		}

		// User is authorised — return the enclosed content.
		return wp_kses_post( do_shortcode( $content ) );
	}

	/*
	|----------------------------------------------------------------------
	| Shortcode: [oasso_login_button]
	|----------------------------------------------------------------------
	|
	| Usage:
	|   [oasso_login_button idp="my-idp" text="Login with SSO" class="my-button"]
	|
	| Attributes:
	|   idp         — IdP slug. If empty, uses the first enabled IdP.
	|   text        — Button text (default: "Login with SSO").
	|   class       — Additional CSS classes for the link element.
	|   redirect_to — URL to redirect after login (default: current page).
	|
	*/

	/**
	 * Render the [oasso_login_button] shortcode.
	 *
	 * @since 1.0.0
	 *
	 * @param array|string $atts Shortcode attributes.
	 *
	 * @return string HTML output, or empty string if user is already logged in.
	 */
	public function render_login_button( $atts ): string {
		$atts = shortcode_atts(
			array(
				'idp'         => '',
				'text'        => self::DEFAULT_BUTTON_TEXT,
				'class'       => '',
				'redirect_to' => '',
			),
			$atts,
			'oasso_login_button'
		);

		// If the user is already logged in, return nothing.
		if ( is_user_logged_in() ) {
			return '';
		}

		// Resolve IdP slug.
		$idp_slug = sanitize_key( $atts['idp'] );

		if ( empty( $idp_slug ) ) {
			$idp_slug = $this->get_first_enabled_idp_slug();

			if ( empty( $idp_slug ) ) {
				return '';
			}
		}

		// Resolve redirect URL (default to current page).
		$redirect_to = $atts['redirect_to'];

		if ( empty( $redirect_to ) ) {
			$redirect_to = $this->get_current_url();
		}

		// Build the SSO URL with CSRF nonce.
		$sso_url = add_query_arg(
			array(
				'oasso_sso'    => '1',
				'idp'         => rawurlencode( $idp_slug ),
				'redirect_to' => rawurlencode( $redirect_to ),
				'_oasso_nonce' => wp_create_nonce( 'oasso-sso-initiate' ),
			),
			home_url( '/' )
		);

		// Load IdP config for button customization.
		$idp_config = new IdP_Config();
		$config     = $idp_config->get( $idp_slug );

		// Build CSS classes.
		$classes = 'oasso-sso-button';

		if ( ! empty( $atts['class'] ) ) {
			$extra = array_map( 'sanitize_html_class', explode( ' ', $atts['class'] ) );
			$extra = array_filter( $extra );
			if ( ! empty( $extra ) ) {
				$classes .= ' ' . implode( ' ', $extra );
			}
		}

		// Button text: shortcode attr > per-IdP config > default.
		$text = $atts['text'];
		if ( self::DEFAULT_BUTTON_TEXT === $text && ! empty( $config['button_text'] ) ) {
			$text = $config['button_text'];
		}

		// Inline style from per-IdP background color.
		$style = '';
		if ( ! empty( $config['button_bg_color'] ) ) {
			$style = sprintf( ' style="background-color:%s;border-color:%s;color:#fff;"', esc_attr( $config['button_bg_color'] ), esc_attr( $config['button_bg_color'] ) );
		}

		// Icon from per-IdP config.
		$icon_html = '';
		if ( ! empty( $config['button_icon_url'] ) ) {
			$icon_html = sprintf(
				'<img src="%s" alt="" class="oasso-btn-icon"> ',
				esc_url( $config['button_icon_url'] )
			);
		}

		return sprintf(
			'<a href="%s" class="%s"%s>%s%s</a>',
			esc_url( $sso_url ),
			esc_attr( $classes ),
			$style,
			$icon_html,
			esc_html( $text )
		);
	}

	/*
	|----------------------------------------------------------------------
	| Private Helpers
	|----------------------------------------------------------------------
	*/

	/**
	 * Wrap a restriction message in a styled container div.
	 *
	 * @since 1.0.0
	 *
	 * @param string $message The message HTML (already sanitised via wp_kses_post).
	 *
	 * @return string The wrapped HTML.
	 */
	private function wrap_message( string $message ): string {
		return '<div class="oasso-restricted-message">' . $message . '</div>';
	}

	/**
	 * Get the slug of the first enabled IdP.
	 *
	 * @since 1.0.0
	 *
	 * @return string The IdP slug, or empty string if none are enabled.
	 */
	private function get_first_enabled_idp_slug(): string {
		$idp_config = new IdP_Config();
		$enabled    = $idp_config->get_enabled();

		if ( empty( $enabled ) ) {
			return '';
		}

		// Return the first key (slug) from the enabled IdPs array.
		$slugs = array_keys( $enabled );

		return $slugs[0];
	}

	/**
	 * Get the current page URL.
	 *
	 * Uses the WordPress global server variables to reconstruct the
	 * full URL of the page being viewed.
	 *
	 * @since 1.0.0
	 *
	 * @return string The current page URL, or home URL as fallback.
	 */
	private function get_current_url(): string {
		global $wp;

		if ( isset( $wp->request ) ) {
			return home_url( add_query_arg( array(), $wp->request ) );
		}

		return home_url( '/' );
	}
}
