<?php
/**
 * Login Handler Module.
 *
 * Integration hub where SAML responses become WordPress logins.
 * Handles wp-login.php SSO button rendering, ACS endpoint processing,
 * SSO initiation, force-SSO redirects, and SP-initiated SLO.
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
 * Class Login_Handler
 *
 * Core module that bridges SAML SSO with the WordPress authentication system.
 *
 * @since 1.0.0
 */
class Login_Handler implements Module_Interface {

	/**
	 * IdP configuration model instance.
	 *
	 * @since 1.0.0
	 * @var IdP_Config
	 */
	private $idp_config;

	/**
	 * Specific reason the last create_user_from_saml() attempt failed, carried
	 * to the caller so it can be written to the DEBUG log (a diagnostic detail,
	 * not a security event — it must never go to the audit log). Empty when the
	 * failure has no specific actionable reason.
	 *
	 * @since 2.1.5
	 * @var string
	 */
	private string $create_error = '';

	/**
	 * Why the last find_existing_user() call failed to match a user, carried
	 * to the denial branch so the DEBUG log can say WHY the lookup missed.
	 *
	 * Diagnostic only — never written to the audit log, and never shown to
	 * the visitor.
	 *
	 * @since 2.5.0
	 * @var string
	 */
	private string $lookup_note = '';

	/**
	 * Structured facts about the account that blocked the last provisioning
	 * attempt, merged into the DEBUG log context so entries stay greppable
	 * as well as readable.
	 *
	 * @since 2.5.0
	 * @var array
	 */
	private array $create_context = array();

	/**
	 * Constructor.
	 *
	 * @since 1.0.0
	 */
	public function __construct() {
		$this->idp_config = new IdP_Config();
	}

	/**
	 * Initialise the module by registering all WordPress hooks.
	 *
	 * @since 1.0.0
	 *
	 * @return void
	 */
	public function init(): void {
		// Render SSO button(s) on wp-login.php.
		add_action( 'login_form', array( $this, 'render_sso_buttons' ) );

		// Show error messages on the login page.
		add_filter( 'login_message', array( $this, 'render_login_error' ) );

		// Redirect wp-login.php to IdP when Force SSO is enabled.
		add_action( 'login_init', array( $this, 'handle_force_sso_login_page' ) );

		// Listen for ACS and SSO initiation endpoints on WordPress init.
		add_action( 'init', array( $this, 'handle_endpoints' ) );

		// Trigger SP-initiated SLO on logout if configured.
		add_action( 'wp_logout', array( $this, 'handle_logout' ) );

		// Hide the WP admin bar for subscriber-only users when the
		// `hide_admin_bar_subscribers` setting is on. Lives here (not in
		// the Admin module) because the admin bar renders on FRONT-END
		// requests, where Admin::is_available() returns false and that
		// module's init() never runs.
		add_action( 'after_setup_theme', array( $this, 'maybe_hide_admin_bar' ) );

		// Force-SSO credential guards (reject native password / XML-RPC /
		// Application-Password auth when Force SSO is on). Registered here so
		// mixed-mode sites pay no overhead. See A1 (CWE-287).
		$this->register_force_sso_auth_guards();
	}

	/**
	 * Check whether the module can run.
	 *
	 * This is a core module — always available.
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
		return 'core';
	}

	/*
	|----------------------------------------------------------------------
	| Endpoint Router
	|----------------------------------------------------------------------
	*/

	/**
	 * Route incoming requests to the appropriate handler.
	 *
	 * Listens on WordPress `init` for the query parameters, checked in this
	 * order:
	 * - `?oasso_test=1` — admin "Test Connection" round trip
	 * - `?oasso_sso=1`  — initiate SSO with an IdP
	 * - any protocol engine's login callback query var, resolved via the
	 *   {@see Protocol_Registry} — e.g. `?oasso_acs=1` for SAML
	 * - `?oasso_slo=1`  — Single Logout endpoint (IdP-initiated)
	 *
	 * @since 1.0.0
	 * @since 3.0.0 The SAML ACS route (`?oasso_acs=1`) is now resolved
	 *              through Protocol_Registry instead of being hard-coded
	 *              here, so a new protocol engine never requires editing
	 *              this method. Precedence is otherwise unchanged from
	 *              pre-2.8.0: test, then sso, then (now via the registry)
	 *              acs, then slo — so a request carrying both oasso_acs=1
	 *              and oasso_slo=1 still resolves as ACS, as it always has.
	 * @since 3.1.3 Every routed request is sent WordPress's no-cache headers
	 *              before its handler runs; see send_no_cache_headers().
	 *              A request that matches no route is left untouched.
	 *
	 * @return void
	 */
	public function handle_endpoints(): void {
		// phpcs:disable WordPress.Security.NonceVerification.Recommended -- These are public protocol endpoints; IdPs cannot generate WP nonces.
		if ( isset( $_GET['oasso_test'] ) && '1' === $_GET['oasso_test'] ) {
			$this->send_no_cache_headers();
			$this->handle_test_initiate();
			return;
		}

		if ( isset( $_GET['oasso_sso'] ) && '1' === $_GET['oasso_sso'] ) {
			$this->send_no_cache_headers();
			$this->handle_sso_initiate();
			return;
		}

		// Every protocol's login callback routes through the registry, so
		// adding a protocol never edits this method. This is checked before
		// oasso_slo below to preserve the original precedence: a request
		// carrying both oasso_acs=1 and oasso_slo=1 resolves as ACS, exactly
		// as the old hard-coded elseif chain did.
		$engine = Protocol_Registry::resolve_callback( wp_unslash( $_GET ) );

		if ( $engine instanceof Protocol_Engine ) {
			$this->send_no_cache_headers();

			if ( 'saml' === $engine->get_protocol() ) {
				// The SAML ACS carries orchestration this release deliberately
				// does not disturb: the A5 uniform failure-timing floor, the
				// test-mode relay state, and issuer-based IdP resolution.
				$this->handle_acs();
				return;
			}

			$this->handle_protocol_callback( $engine );
			return;
		}

		// IdP-initiated SLO is SAML-only — LogoutRequest has no OIDC
		// counterpart in this release (back-channel logout is deferred),
		// so it stays an explicit route rather than an interface method.
		if ( isset( $_GET['oasso_slo'] ) && '1' === $_GET['oasso_slo'] ) {
			$this->send_no_cache_headers();
			$this->handle_idp_slo();
			return;
		}
		// phpcs:enable WordPress.Security.NonceVerification.Recommended
	}

	/**
	 * Tell browsers and intermediaries not to store this response.
	 *
	 * Called by the router for each request it hands to a handler. Those
	 * responses are redirects and pages carrying one-time values — a
	 * SAMLRequest, an OIDC state, a relay state, an error token — and a
	 * stored copy served again later could only replay something that is no
	 * longer valid. Done in the router rather than in each handler so every
	 * exit a handler has, including its error redirects, is covered.
	 *
	 * Skipped once output has started: the headers can no longer be sent,
	 * and trying would only raise a PHP warning.
	 *
	 * @since 3.1.3
	 *
	 * @return void
	 */
	private function send_no_cache_headers(): void {
		if ( ! headers_sent() ) {
			nocache_headers();
		}
	}

	/**
	 * Shared callback handler for non-SAML protocol engines.
	 *
	 * @since 3.0.0
	 *
	 * @param Protocol_Engine $engine The engine that owns this callback.
	 *
	 * @return void Exits.
	 */
	private function handle_protocol_callback( Protocol_Engine $engine ): void {
		// phpcs:disable WordPress.Security.NonceVerification.Recommended -- Public protocol endpoint; the OP cannot generate a WP nonce. CSRF is covered by the state transient plus the browser-binding cookie (see OIDC_RP::assert_browser_binding()).
		$request = array_map( 'sanitize_text_field', wp_unslash( $_GET ) );
		// phpcs:enable WordPress.Security.NonceVerification.Recommended

		$idp_slug = $engine->resolve_idp_from_callback( $request );

		if ( '' === $idp_slug ) {
			wp_safe_redirect( oasso_login_error_url( __( 'This sign-in attempt has expired. Please try again.', 'open-access-sso' ) ) );
			exit;
		}

		$idp_config = $this->idp_config->get( $idp_slug );
		$idp_config = is_array( $idp_config ) ? $idp_config : array();
		$started    = microtime( true );

		// Scope of this try is deliberate: it wraps ONLY complete_login().
		// Both redirects below sit outside it (one before the try, one
		// inside the catch block) rather than inside a try that catches
		// \Throwable — a redirect signals itself to the test harness by
		// throwing, and a surrounding catch ( \Throwable ) would silently
		// absorb that signal. See the comment on OssaWpRedirectException in
		// tests/bootstrap.php.
		try {
			$sso_data = $engine->complete_login( $idp_slug, $request );
		} catch ( \Throwable $e ) {
			// \Throwable, not \Exception: an \Error escaping a protocol
			// engine (e.g. a malformed OP response tripping a TypeError)
			// must still hit the failure floor, the audit hook, and the
			// redirect below — not bypass all three by propagating further.
			//
			// NOT forced (unlike handle_acs()'s SAML twin would be tempted
			// to be, but isn't): Debug_Logger caps at 200 entries, FIFO, in
			// one wp_options row, with no per-event-type quota. This
			// callback is an unauthenticated endpoint — forcing this entry
			// would let anyone flood the debug log with bad `state` values
			// and evict every other diagnostic. The durable trail is
			// Hook_API::fire_login_failed() below, which writes an
			// Audit_Log row regardless of debug_mode; this entry is
			// supplementary detail, gated the same way its SAML twin is.
			Debug_Logger::log(
				'oidc_login_failed',
				$e->getMessage(),
				array( 'idp_slug' => $idp_slug )
			);

			Hook_API::fire_login_failed( $e->getMessage(), $idp_slug, $idp_config );

			// The same uniform failure-timing floor handle_acs() applies to
			// SAML (A5), via its existing helper/global pair rather than a
			// second implementation of the same defence — two floors that
			// can drift apart is worse than one.
			oasso_enforce_min_duration( $started, $this->resolve_failure_floor_ms( $idp_slug, $idp_config ) );

			wp_safe_redirect( oasso_login_error_url( $e->getMessage() ) );
			exit;
		}

		// Test-mode interception. The flag was set server-side, in the
		// transaction transient OIDC_RP::start_login() wrote at initiate
		// time (see its $test_mode parameter) — it never travelled through
		// `state`, the redirect URL, or any value the OP or the browser
		// could see or replay, so neither of them can forge or strip it.
		// This is deliberately unlike SAML, whose test mode is encoded in
		// RelayState and round-trips through the IdP — see
		// is_test_mode_relay_state() — because that channel simply isn't
		// available here: an OIDC provider echoes `state`, not an opaque
		// site-chosen URL, back to the callback. Checked, and acted on,
		// strictly before process_sso_login() below: a test-mode response
		// must never create or sign in a user.
		if ( ! empty( $sso_data['test_mode'] ) ) {
			$this->handle_protocol_test_response( $sso_data, $idp_slug );
			return;
		}

		$this->process_sso_login( $sso_data, $idp_slug, (string) ( $sso_data['relay_state'] ?? '' ) );
	}

	/**
	 * Handle a test-mode callback from a non-SAML protocol engine.
	 *
	 * The OIDC counterpart to handle_test_response() below, but simpler:
	 * SAML's version has two authentication paths because its ACS is a
	 * cross-origin POST, which browsers can drop the WP auth cookie from
	 * outside a ~2-minute SameSite=Lax carve-out — see the docblock on
	 * handle_test_response() and the "Test-connection cookie bug" project
	 * memory. The OIDC callback is a top-level GET redirect, which Lax
	 * permits unconditionally, so the admin's session cookie is reliably
	 * present here and only the direct is_user_logged_in() check is
	 * needed. (This is also why OIDC_RP never sends response_mode=form_post
	 * — see the comment on that in OIDC_RP::start_login().)
	 *
	 * Never creates a user and never logs anyone in: this is called
	 * instead of process_sso_login(), not before or after it.
	 *
	 * @since 3.0.0
	 *
	 * @param array  $sso_data Validated data from the engine's complete_login(),
	 *                         with the same {name_id, name_id_format,
	 *                         session_index, attributes} shape SAML's test
	 *                         path stores — see handle_test_response().
	 * @param string $idp_slug The IdP slug this test was run against.
	 *
	 * @return void Exits after redirect.
	 */
	private function handle_protocol_test_response( array $sso_data, string $idp_slug ): void {
		if ( ! is_user_logged_in() || ! current_user_can( 'manage_options' ) ) {
			wp_safe_redirect( oasso_login_error_url( __( 'Test mode requires an active admin session.', 'open-access-sso' ) ) );
			exit;
		}

		$user_id = get_current_user_id();

		// Same shape handle_test_response() stores for SAML — the three
		// screens that read oasso_test_results (attribute mapping, role
		// mapping, WooCommerce) work unmodified for either protocol.
		$test_result = array(
			'idp_slug'       => $idp_slug,
			'name_id'        => $sso_data['name_id'] ?? '',
			'name_id_format' => $sso_data['name_id_format'] ?? '',
			'session_index'  => $sso_data['session_index'] ?? '',
			'attributes'     => $sso_data['attributes'] ?? array(),
			'timestamp'      => time(),
		);

		$stored_results = get_user_meta( $user_id, 'oasso_test_results', true );
		if ( ! is_array( $stored_results ) ) {
			$stored_results = array();
		}

		$stored_results[ $idp_slug ] = $test_result;

		update_user_meta( $user_id, 'oasso_test_results', $stored_results );
		update_user_meta( $user_id, 'oasso_last_tested_idp', $idp_slug );

		// Redirect to IdP list with test result expanded — same destination
		// handle_test_response() uses for SAML.
		wp_safe_redirect(
			add_query_arg(
				array(
					'page'        => 'open-access-sso',
					'tab'         => 'idp',
					'test_result' => $idp_slug,
				),
				admin_url( 'admin.php' )
			)
		);
		exit;
	}

	/*
	|----------------------------------------------------------------------
	| SSO Initiation
	|----------------------------------------------------------------------
	*/

	/**
	 * Initiate SAML SSO by generating an AuthnRequest and redirecting to the IdP.
	 *
	 * Triggered when `?oasso_sso=1` is in the URL. Determines the target IdP
	 * from `$_GET['idp']` or falls back to the first enabled IdP.
	 *
	 * @since 1.0.0
	 * @since 3.0.0 Wraps the engine's start_login() call in a \Throwable
	 *              guard — see the comment on that try block below.
	 *
	 * @return void Exits after redirect or POST form output.
	 */
	public function handle_sso_initiate(): void {
		// phpcs:disable WordPress.Security.NonceVerification.Recommended -- Nonce verified below; GET params read before verification for the confirmation page.
		$idp_slug = isset( $_GET['idp'] ) ? sanitize_key( $_GET['idp'] ) : '';

		// CSRF protection: verify nonce on SSO initiation.
		// If missing/invalid (e.g., deep link or bookmark), show a confirmation page.
		$nonce_valid = isset( $_GET['_oasso_nonce'] ) && wp_verify_nonce( sanitize_key( $_GET['_oasso_nonce'] ), 'oasso-sso-initiate' );
		if ( ! $nonce_valid && ! is_user_logged_in() ) {
			$this->render_sso_confirmation( $idp_slug );
			exit;
		}

		// Fall back to the first enabled IdP if none specified.
		if ( empty( $idp_slug ) ) {
			$enabled = $this->idp_config->get_enabled();
			if ( empty( $enabled ) ) {
				wp_safe_redirect( wp_login_url() );
				exit;
			}
			$idp_slug = array_key_first( $enabled );
		}

		$config = $this->idp_config->get( $idp_slug );
		if ( null === $config || empty( $config['enabled'] ) ) {
			wp_safe_redirect( wp_login_url() );
			exit;
		}

		// Determine relay state — where the user wanted to go.
		$relay_state = $this->determine_relay_state();
		// phpcs:enable WordPress.Security.NonceVerification.Recommended

		Debug_Logger::log( 'sso_initiated', 'SSO initiation started', array( 'idp_slug' => $idp_slug ) );

		// Resolve through the registry rather than instantiating SAML_SP
		// directly, so this works for whichever protocol the IdP declares.
		$engine = Protocol_Registry::for_idp( $idp_slug );

		if ( ! $engine instanceof Protocol_Engine ) {
			wp_safe_redirect( oasso_login_error_url( __( 'That sign-in method is not available.', 'open-access-sso' ) ) );
			exit;
		}

		// Scope of this try is deliberate, mirroring handle_protocol_callback():
		// it wraps ONLY the engine call. Both redirects below sit outside it
		// — a redirect signals itself to the test harness by throwing, and a
		// surrounding catch ( \Throwable ) would silently absorb that signal
		// (see the comment on OssaWpRedirectException in tests/bootstrap.php).
		try {
			$result = $engine->start_login( $idp_slug, $relay_state );
		} catch ( \Throwable $e ) {
			// \Throwable, not \Exception: before this fix, ANY engine whose
			// start_login() throws — an OIDC IdP between being saved and
			// having discovery run (no authorization_endpoint yet), one with
			// no client_id, one with a non-HTTPS endpoint, or a SAML IdP
			// with no sso_url configured — turned wp-login.php into an
			// uncaught-exception page for the WHOLE SITE whenever Force SSO
			// sends every unauthenticated visitor here, on a host with no
			// server logs to diagnose it from.
			//
			// NOT forced: matching handle_protocol_callback()'s SAML/OIDC
			// callback twin, Debug_Logger's shared 200-entry FIFO must not
			// be floodable from an endpoint reachable by anyone who can load
			// wp-login.php. The durable trail is Hook_API::fire_login_failed()
			// below, which writes an Audit_Log row regardless of debug_mode.
			Debug_Logger::log(
				'sso_initiate_failed',
				$e->getMessage(),
				array( 'idp_slug' => $idp_slug )
			);

			Hook_API::fire_login_failed( $e->getMessage(), $idp_slug, $config );

			wp_safe_redirect( oasso_login_error_url( $e->getMessage() ) );
			exit;
		}

		// Route on the ENGINE's own returned binding, not the admin-configured
		// $config['sso_binding']: those can disagree, and only the engine's
		// answer is safe to act on. SAML's start_login() always returns a
		// binding that matches its config (see SAML_SP::encode_saml_message()),
		// so this changes nothing for SAML — but an OIDC engine always
		// returns 'redirect' (OIDC has no POST-binding concept) regardless of
		// what $config['sso_binding'] says, and $config['sso_binding'] CAN be
		// 'post' on an OIDC config: the settings form cannot set it, but
		// Admin::apply_import_payload() passes an imported config straight
		// through, so a crafted or foreign export can. Branching on
		// $config['sso_binding'] here (rather than $result['binding']) would
		// pass $result['saml_request'] — a key OIDC's start_login() never
		// returns — to render_post_binding_form()'s non-nullable string
		// parameter, a TypeError on every login attempt against that IdP.
		if ( 'post' === ( $result['binding'] ?? 'redirect' ) ) {
			// POST binding: output an auto-submit form.
			$this->render_post_binding_form( $result['url'], $result['saml_request'], $relay_state );
			exit;
		}

		// Redirect binding (default).
		wp_redirect( $result['url'] ); // phpcs:ignore WordPress.Security.SafeRedirect.wp_redirect_wp_redirect -- Redirecting to external IdP SSO URL.
		exit;
	}

	/**
	 * Determine the SAML relay state — the URL to return the user to after SSO.
	 *
	 * Resolution priority:
	 *   1. `?redirect_to` GET param (validated against same-site rule).
	 *   2. HTTP referer, skipping wp-login.php to avoid a redirect loop.
	 *   3. admin_url() as a safe fallback.
	 *
	 * All URL inputs are validated via wp_validate_redirect() to block open
	 * redirects to external URLs (CWE-601 / BUG-REPORT-2026-04-18 finding M2).
	 * The referer branch was previously missing this validation — wrapping it
	 * here mirrors the adjacent redirect_to handling and closes the gap.
	 *
	 * @since 2.2.0
	 *
	 * @return string Validated same-site URL, never an external URL.
	 */
	private function determine_relay_state(): string {
		$relay_state = '';
		if ( isset( $_GET['redirect_to'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended
			$relay_state = wp_validate_redirect(
				esc_url_raw( wp_unslash( $_GET['redirect_to'] ) ), // phpcs:ignore WordPress.Security.NonceVerification.Recommended
				''
			);
		}
		if ( empty( $relay_state ) ) {
			$referer = wp_get_referer();
			// Don't use wp-login.php as relay state — it would redirect back to login after SSO.
			// Validate the referer via wp_validate_redirect() to prevent open redirects (CWE-601).
			if ( $referer && false === strpos( $referer, 'wp-login.php' ) ) {
				$relay_state = wp_validate_redirect( $referer, '' );
			}
		}
		if ( empty( $relay_state ) ) {
			$relay_state = admin_url();
		}
		return $relay_state;
	}

	/*
	|----------------------------------------------------------------------
	| Test Connection
	|----------------------------------------------------------------------
	*/

	/**
	 * Initiate a test SSO flow for admins to inspect SAML attributes or
	 * OpenID Connect claims.
	 *
	 * Triggered when `?oasso_test=1` is in the URL. Only available to
	 * users with the `manage_options` capability. Dispatches on the IdP's
	 * configured protocol — see handle_test_initiate_saml() and
	 * handle_test_initiate_oidc() below.
	 *
	 * @since 1.0.0
	 * @since 3.0.0 Refused to run against an OIDC-protocol IdP outright.
	 * @since 3.0.0 That refusal is gone. It rested on the assumption that
	 *              an OIDC test connection could only be built by actually
	 *              completing the authorization round trip and logging the
	 *              admin in through the provider — but SAML's own test mode
	 *              already disproves that: it completes a real round trip
	 *              too, and stays safe by intercepting the response before
	 *              it reaches process_sso_login() rather than by avoiding
	 *              the round trip. handle_protocol_test_response() in
	 *              class-login-handler.php applies the same intercept to
	 *              the OIDC callback.
	 *
	 * @return void Exits after redirect or POST form output.
	 */
	private function handle_test_initiate(): void {
		// Security: only admins may use the test endpoint.
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to perform this action.', 'open-access-sso' ) );
		}

		// CSRF protection: this admin-only endpoint initiates a privileged SAML
		// flow and stores test-flow state, so it must verify a nonce in addition
		// to the capability check above. The nonce is minted by wp_nonce_url() on
		// the "Test Connection" / "Test Again" links in the IdP-list admin view —
		// a same-origin GET where the nonce is reliable (unlike the cross-origin
		// ACS POST handled later, which cannot carry a WP nonce).
		$nonce = isset( $_GET['_wpnonce'] ) ? sanitize_text_field( wp_unslash( $_GET['_wpnonce'] ) ) : '';
		if ( ! wp_verify_nonce( $nonce, 'oasso-test-initiate' ) ) {
			wp_die( esc_html__( 'Security check failed. Please return to the admin and try the test link again.', 'open-access-sso' ) );
		}

		$idp_slug = isset( $_GET['idp'] ) ? sanitize_key( $_GET['idp'] ) : '';

		// Fall back to the first enabled IdP if none specified.
		if ( empty( $idp_slug ) ) {
			$enabled = $this->idp_config->get_enabled();
			if ( empty( $enabled ) ) {
				wp_safe_redirect( admin_url( 'admin.php?page=open-access-sso&tab=idp&error=' . rawurlencode( __( 'No enabled Identity Providers found.', 'open-access-sso' ) ) ) );
				exit;
			}
			$idp_slug = array_key_first( $enabled );
		}

		$config = $this->idp_config->get( $idp_slug );
		if ( null === $config || empty( $config['enabled'] ) ) {
			wp_safe_redirect( admin_url( 'admin.php?page=open-access-sso&tab=idp&error=' . rawurlencode( __( 'The selected Identity Provider is not enabled.', 'open-access-sso' ) ) ) );
			exit;
		}

		// Protocol-aware dispatch. Reads the config's own normalised
		// `protocol` key (set by IdP_Config::get()) rather than sniffing
		// for `sso_url`, which would misreport a half-configured SAML IdP
		// as non-SAML.
		if ( 'oidc' === ( $config['protocol'] ?? 'saml' ) ) {
			$this->handle_test_initiate_oidc( $idp_slug );
			return;
		}

		$this->handle_test_initiate_saml( $idp_slug );
	}

	/**
	 * SAML half of handle_test_initiate().
	 *
	 * Encodes test mode into the relay state and records the admin's
	 * identity in a side-channel transient, because SAML's ACS is a
	 * cross-origin POST — see the docblock on handle_test_response() for
	 * why that transient exists at all.
	 *
	 * @since 3.0.0 Extracted from handle_test_initiate() verbatim (no
	 *              behaviour change) to make room for the OIDC dispatch
	 *              above.
	 *
	 * @param string $idp_slug Target IdP slug. Caller has already confirmed
	 *                         it exists, is enabled, and is SAML-protocol.
	 *
	 * @return void Exits after redirect or POST form output.
	 */
	private function handle_test_initiate_saml( string $idp_slug ): void {
		// Build relay state with test mode indicator. The `oasso_test_mode=1`
		// query param is the legacy detection signal — kept as a fallback for
		// the case where the transient lookup (below) doesn't fire. The
		// transient is the primary signal in 2.0.1+.
		$relay_state = add_query_arg(
			array(
				'page'           => 'open-access-sso',
				'tab'            => 'idp',
				'oasso_test_mode' => '1',
				'idp'            => $idp_slug,
			),
			admin_url( 'admin.php' )
		);

		$saml_sp = new SAML_SP();
		$result  = $saml_sp->create_authn_request( $idp_slug, $relay_state );

		// Record the admin's identity in a transient keyed by the AuthnRequest
		// ID. The ACS callback looks this up via InResponseTo to authenticate
		// the test-mode flow WITHOUT relying on the admin's WP auth cookie.
		// Modern browsers block the SameSite=Lax `wordpress_logged_in_*` cookie
		// on the cross-origin POST from the IdP after the ~2-minute Lax+POST
		// carveout — so `is_user_logged_in()` at ACS time is unreliable.
		// This block runs in a same-origin GET context where the cookie is
		// reliable, and current_user_can('manage_options') is verified above.
		// The transient is one-shot: ACS deletes it immediately on lookup.
		if ( ! empty( $result['request_id'] ) ) {
			$clock_skew = oasso_get_clock_skew();
			$test_ttl   = max( $clock_skew * 2, 600 );
			set_transient(
				'oasso_test_' . $result['request_id'],
				array(
					'user_id'  => get_current_user_id(),
					'idp_slug' => $idp_slug,
					'created'  => time(),
				),
				$test_ttl
			);
		}

		// Route on the engine's own returned binding, not $config['sso_binding']
		// — see the matching comment in handle_sso_initiate() for why. This
		// path is guarded to SAML-only by the caller, so $result['binding']
		// and $config['sso_binding'] agree today; reading the engine's
		// answer keeps that true if this guard is ever loosened, rather
		// than by coincidence.
		if ( 'post' === ( $result['binding'] ?? 'redirect' ) ) {
			$this->render_post_binding_form( $result['url'], $result['saml_request'], $relay_state );
			exit;
		}

		// Redirect binding (default).
		wp_redirect( $result['url'] ); // phpcs:ignore WordPress.Security.SafeRedirect.wp_redirect_wp_redirect -- Redirecting to external IdP SSO URL.
		exit;
	}

	/**
	 * OIDC half of handle_test_initiate().
	 *
	 * Runs the exact same authorization-code flow start_login() builds for
	 * a real login — same PKCE, same nonce, same browser-binding cookie —
	 * with test mode marked in the transaction transient rather than in
	 * any value that leaves the server. See the $test_mode parameter on
	 * {@see OIDC_RP::start_login()} for why that placement is what makes
	 * the flag unforgeable, and handle_protocol_test_response() for where
	 * the callback later reads it back.
	 *
	 * Deliberately no relay_state (passed as ''): the value plays no part
	 * in test-mode detection here (unlike SAML's RelayState trick) and
	 * handle_protocol_test_response() never uses it, so there is nothing
	 * for it to carry.
	 *
	 * @since 3.0.0
	 *
	 * @param string $idp_slug Target IdP slug. Caller has already confirmed
	 *                         it exists, is enabled, and is OIDC-protocol.
	 *
	 * @return void Exits after redirect.
	 */
	private function handle_test_initiate_oidc( string $idp_slug ): void {
		$oidc_rp = new OIDC_RP();

		try {
			$result = $oidc_rp->start_login( $idp_slug, '', true );
		} catch ( \Throwable $e ) {
			// A half-configured OIDC IdP (no discovery run yet, no client
			// ID) is a completely ordinary state for an admin to be testing
			// FROM — that is exactly what this button exists to diagnose —
			// so this reports back to the IdP list rather than surfacing a
			// fatal error page, mirroring the other configuration-error
			// redirects earlier in handle_test_initiate().
			wp_safe_redirect(
				admin_url( 'admin.php?page=open-access-sso&tab=idp&error=' . rawurlencode( $e->getMessage() ) )
			);
			exit;
		}

		// OIDC_RP::start_login() always returns the redirect binding — OIDC
		// has no POST-binding concept — so there is no binding branch here.
		wp_redirect( $result['url'] ); // phpcs:ignore WordPress.Security.SafeRedirect.wp_redirect_wp_redirect -- Redirecting to external IdP authorization endpoint.
		exit;
	}

	/*
	|----------------------------------------------------------------------
	| Assertion Consumer Service (ACS)
	|----------------------------------------------------------------------
	*/

	/**
	 * The SAML engine used by handle_acs().
	 *
	 * A one-line seam so a test can substitute an engine; production always
	 * gets a real SAML_SP.
	 *
	 * @since 3.1.1
	 *
	 * @return SAML_SP
	 */
	protected function make_saml_sp(): SAML_SP {
		return new SAML_SP();
	}

	/**
	 * Handle the Assertion Consumer Service endpoint.
	 *
	 * Triggered when `?oasso_acs=1` is in the URL. Receives the SAML Response
	 * from the IdP via HTTP POST, validates it, and processes the login.
	 *
	 * @since 1.0.0
	 *
	 * @return void Exits after redirect.
	 */
	public function handle_acs(): void {
		// Stamped before anything else: the catch block below needs the true start
		// time to apply the failure floor to a failed *login attempt* — a bare GET
		// with no SAMLResponse never reaches that block, so it never pays the floor.
		$started = microtime( true );

		// phpcs:disable WordPress.Security.NonceVerification.Missing -- SAML Response is posted by an external IdP; nonce verification is not possible.
		if ( empty( $_POST['SAMLResponse'] ) ) {
			// No timing oracle to cover here: an attacker probing the decryption path
			// always posts a SAMLResponse, and baseline site latency is trivially
			// measurable from any other URL. Applying the floor to this exit would only
			// let a bare `GET /?oasso_acs=1` (~100 bytes) hold a PHP worker for the
			// configured floor duration — a denial-of-service amplifier for free.
			wp_safe_redirect( oasso_login_error_url( __( 'No SAML Response received.', 'open-access-sso' ) ) );
			exit;
		}

		$saml_response = preg_replace( '/[^A-Za-z0-9+\/=]/', '', wp_unslash( $_POST['SAMLResponse'] ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Base64 SAML data requires custom sanitizer; sanitize_text_field corrupts newlines.
		$relay_state   = isset( $_POST['RelayState'] ) ? sanitize_text_field( wp_unslash( $_POST['RelayState'] ) ) : '';
		// phpcs:enable WordPress.Security.NonceVerification.Missing

		// Determine which IdP this response belongs to. Resolve by the response's
		// own Issuer when the RelayState carries no explicit idp param, so a
		// non-first IdP's response is verified against the correct certificate
		// (multi-IdP). Falls back to the first enabled IdP as a last resort.
		$idp_slug = $this->determine_idp_for_response( $relay_state, $saml_response );

		Debug_Logger::log( 'acs_received', 'ACS endpoint received SAML response', array( 'idp_slug' => $idp_slug ) );

		try {
			$saml_sp   = $this->make_saml_sp();
			$saml_data = $saml_sp->process_response( $saml_response, $idp_slug );
		} catch ( \Throwable $e ) {
			// \Throwable, not \Exception: a TypeError from a malformed document
			// must still hit the audit hook, the failure floor and the redirect
			// below — the same rule handle_protocol_callback() already applies.
			// Safe here because the try holds no redirect call the harness
			// signals with an \Error.
			Debug_Logger::log(
				'response_error',
				'SAML response processing failed',
				array(
					'idp_slug' => $idp_slug,
					'error'    => $e->getMessage(),
				)
			);

			// Fire login-failed hook for audit logging.
			$idp_config_data = $this->idp_config->get( $idp_slug );
			Hook_API::fire_login_failed(
				$e->getMessage(),
				$idp_slug ? $idp_slug : '',
				is_array( $idp_config_data ) ? $idp_config_data : array()
			);

			oasso_enforce_min_duration(
				$started,
				$this->resolve_failure_floor_ms( $idp_slug, is_array( $idp_config_data ) ? $idp_config_data : array() )
			);

			wp_safe_redirect( oasso_login_error_url( __( 'SSO authentication failed. Please try again or contact your administrator.', 'open-access-sso' ) ) );
			exit;
		}

		// Test-mode detection. Primary signal: a transient keyed by the
		// AuthnRequest ID, set at initiate-time when the admin's auth cookie
		// is reliably present (same-origin GET). The transient carries the
		// admin's user_id, decoupling test-mode authentication from the WP
		// cookie at ACS time. Secondary signal: legacy URL-based detection
		// via `oasso_test_mode=1` in RelayState — kept as a defensive fallback
		// for IdP-initiated flows or any case where the InResponseTo lookup
		// misses (e.g. upgrades mid-flight).
		$admin_user_id  = 0;
		$is_test        = false;
		$in_response_to = $saml_data['in_response_to'] ?? '';

		if ( ! empty( $in_response_to ) ) {
			$test_session = get_transient( 'oasso_test_' . $in_response_to );

			if ( is_array( $test_session ) && ! empty( $test_session['user_id'] ) ) {
				// One-shot: delete immediately so a replay of the SAML response
				// can't reuse the test-mode data. (The replay store already
				// consumes the request_id inside validate_in_response_to(),
				// so a SAML-level replay fails before this point — but
				// belt-and-braces.)
				delete_transient( 'oasso_test_' . $in_response_to );

				$admin_user_id = (int) $test_session['user_id'];
				$is_test       = true;
			}
		}

		if ( ! $is_test && $this->is_test_mode_relay_state( $relay_state ) ) {
			$is_test = true;
		}

		if ( $is_test ) {
			$this->handle_test_response( $saml_data, $relay_state, $admin_user_id );
			return;
		}

		// Process the login with the validated SAML data. Calls the
		// protocol-neutral method directly — internal code has no reason
		// to route through the deprecated process_saml_login() wrapper.
		$this->process_sso_login( $saml_data, $idp_slug, $relay_state );
	}

	/**
	 * Resolve the minimum duration, in milliseconds, that a failed ACS request must take.
	 *
	 * Uniform error messages alone still leave a timing oracle on the RSA key-unwrap
	 * path: a padding failure returns fast, a successful unwrap that then fails
	 * signature verification returns slow. A fixed floor removes the difference. No
	 * jitter — a floor is the control, and random jitter averages out over the sample
	 * sizes an attacker uses while making behaviour non-deterministic to test.
	 *
	 * Default 0 (off). The recommended value is measured per deployment; see the field
	 * help on the Service Provider tab.
	 *
	 * @since 2.7.0
	 *
	 * @param string               $idp_slug   The IdP slug; '' when none has been resolved yet.
	 * @param array<string, mixed> $idp_config The IdP configuration array; empty when none.
	 *
	 * @return int Minimum duration in milliseconds; 0 disables.
	 */
	private function resolve_failure_floor_ms( string $idp_slug, array $idp_config ): int {
		$floor_ms = (int) oasso_get_setting( 'saml_failure_min_ms', 0 );

		/**
		 * Filters the minimum duration of a failed ACS request, in milliseconds.
		 *
		 * @since 2.7.0
		 *
		 * @param int                  $floor_ms   Minimum duration in milliseconds; 0 disables.
		 * @param string               $idp_slug   The IdP slug, '' when none has been resolved.
		 * @param array<string, mixed> $idp_config The IdP configuration array, empty when none.
		 */
		$floor_ms = apply_filters( 'oasso_saml_failure_min_ms', $floor_ms, $idp_slug, $idp_config );

		// absint() so a filter can never hand a negative floor to the sleep helper.
		return absint( $floor_ms );
	}

	/**
	 * Check whether the relay state indicates a test mode flow.
	 *
	 * Validates that the relay state is an admin URL on the same site
	 * and contains the `oasso_test_mode=1` parameter.
	 *
	 * @since 1.0.0
	 *
	 * @param string $relay_state The relay state URL.
	 *
	 * @return bool True if this is a test mode relay state.
	 */
	private function is_test_mode_relay_state( string $relay_state ): bool {
		if ( empty( $relay_state ) ) {
			return false;
		}

		// Must be on the same site (admin URL).
		$admin_url = admin_url();
		if ( 0 !== strpos( $relay_state, $admin_url ) ) {
			return false;
		}

		// Must contain the test mode parameter.
		$parsed = wp_parse_url( $relay_state );
		if ( empty( $parsed['query'] ) ) {
			return false;
		}

		parse_str( $parsed['query'], $query_params );

		return ! empty( $query_params['oasso_test_mode'] ) && '1' === $query_params['oasso_test_mode'];
	}

	/**
	 * Handle a test mode SAML response.
	 *
	 * Stores the SAML response data in user meta keyed by IdP slug and
	 * redirects to the IdP list with the result expanded.
	 *
	 * Authentication strategy (2.0.1+):
	 *  - If `$admin_user_id` is non-zero (transient-lookup path in handle_acs),
	 *    use it directly. The transient was populated at initiate-time in a
	 *    same-origin GET where the auth cookie was reliable; no further check
	 *    needed at ACS time.
	 *  - If `$admin_user_id` is zero (URL-fallback path), fall back to the
	 *    legacy `is_user_logged_in()` check. This branch only succeeds when
	 *    the WP auth cookie was actually sent on the cross-origin POST (i.e.
	 *    within the browser's Lax+POST 2-minute carveout).
	 *
	 * @since 1.0.0
	 * @since 2.0.1 Added optional `$admin_user_id` for cookie-independent path.
	 *
	 * @param array  $saml_data     Validated SAML data.
	 * @param string $relay_state   The relay state URL containing test mode params.
	 * @param int    $admin_user_id Optional. Admin user_id resolved from the
	 *                              initiate-time transient. When >0, skips the
	 *                              `is_user_logged_in()` cookie-dependent check.
	 *                              Default 0 (legacy fallback path).
	 *
	 * @return void Exits after redirect.
	 */
	private function handle_test_response( array $saml_data, string $relay_state, int $admin_user_id = 0 ): void {
		if ( $admin_user_id > 0 ) {
			// Authoritative: the admin's identity was recorded at initiate-time.
			// The user must still exist and have manage_options today (guards
			// against role changes / user deletion between initiate and ACS).
			$user_id = $admin_user_id;

			if ( ! user_can( $user_id, 'manage_options' ) ) {
				wp_safe_redirect( oasso_login_error_url( __( 'Test mode requires an active admin session.', 'open-access-sso' ) ) );
				exit;
			}
		} else {
			// Legacy fallback path — relies on the WP auth cookie being sent
			// on the cross-origin POST. Works in the Lax+POST 2-min carveout
			// or when no cross-origin POST is involved (IdP-initiated edge).
			if ( ! is_user_logged_in() || ! current_user_can( 'manage_options' ) ) {
				wp_safe_redirect( oasso_login_error_url( __( 'Test mode requires an active admin session.', 'open-access-sso' ) ) );
				exit;
			}
			$user_id = get_current_user_id();
		}

		// Extract IdP slug from the relay state query parameters.
		$idp_slug = '';
		$parsed   = wp_parse_url( $relay_state );
		if ( ! empty( $parsed['query'] ) ) {
			parse_str( $parsed['query'], $query_params );
			$idp_slug = isset( $query_params['idp'] ) ? sanitize_key( $query_params['idp'] ) : '';
		}

		$test_result = array(
			'idp_slug'       => $idp_slug,
			'name_id'        => $saml_data['name_id'] ?? '',
			'name_id_format' => $saml_data['name_id_format'] ?? '',
			'session_index'  => $saml_data['session_index'] ?? '',
			'attributes'     => $saml_data['attributes'] ?? array(),
			'timestamp'      => time(),
		);

		// Store persistently in user meta, keyed by IdP slug.
		$stored_results = get_user_meta( $user_id, 'oasso_test_results', true );
		if ( ! is_array( $stored_results ) ) {
			$stored_results = array();
		}

		$stored_results[ $idp_slug ] = $test_result;

		update_user_meta( $user_id, 'oasso_test_results', $stored_results );
		update_user_meta( $user_id, 'oasso_last_tested_idp', $idp_slug );

		// Redirect to IdP list with test result expanded.
		wp_safe_redirect(
			add_query_arg(
				array(
					'page'        => 'open-access-sso',
					'tab'         => 'idp',
					'test_result' => $idp_slug,
				),
				admin_url( 'admin.php' )
			)
		);
		exit;
	}

	/*
	|----------------------------------------------------------------------
	| SAML Login Processing
	|----------------------------------------------------------------------
	*/

	/**
	 * Process a validated SAML assertion and log the user into WordPress.
	 *
	 * This is the critical integration method that turns SAML data into a
	 * WordPress session. Steps:
	 * 1. Fire pre-login hook
	 * 2. Find existing user by email or oasso_name_id meta
	 * 3. Auto-provision new user if enabled
	 * 4. Check allow-login filter
	 * 5. Store SAML metadata on the user
	 * 6. Fire attribute/role mapping placeholders
	 * 7. Set auth cookie
	 * 8. Fire post-login hook
	 * 9. Redirect to relay state
	 *
	 * @since 1.0.0
	 * @since 3.0.0 Renamed from process_saml_login(); protocol-neutral.
	 *
	 * @param array  $sso_data    Validated data with keys: name_id, attributes, session_index.
	 * @param string $idp_slug    The IdP that issued it.
	 * @param string $relay_state The URL to redirect to after login.
	 *
	 * @return void Exits after redirect.
	 */
	public function process_sso_login( array $sso_data, string $idp_slug, string $relay_state = '' ): void {
		$idp_config_data = $this->idp_config->get( $idp_slug );
		$idp_config_arr  = is_array( $idp_config_data ) ? $idp_config_data : array();
		$attributes      = $sso_data['attributes'] ?? array();
		$name_id         = $sso_data['name_id'] ?? '';
		$session_index   = $sso_data['session_index'] ?? '';
		$is_new_user     = false;

		// Inject NameID as a virtual attribute so mapping rules can reference it.
		if ( ! empty( $name_id ) && ! isset( $attributes['NameID'] ) ) {
			$attributes['NameID'] = $name_id;
		}

		// Step 1: Fire pre-login action.
		Hook_API::fire_pre_login( $attributes, $idp_slug, $idp_config_arr );

		// Step 1b: Domain restriction pre-check (before user creation).
		$allowed_domains = oasso_get_setting( 'allowed_domains', '' );
		if ( ! empty( $allowed_domains ) ) {
			$pre_email = $this->extract_email( $name_id, $attributes, $idp_slug );
			if ( ! empty( $pre_email ) ) {
				$email_domain = substr( strrchr( $pre_email, '@' ), 1 );
				$domains      = array_map( 'trim', explode( ',', $allowed_domains ) );
				$domains      = array_filter( $domains );
				$mode         = oasso_get_setting( 'domain_restriction_mode', 'allow' );
				$domain_match = in_array( strtolower( $email_domain ), array_map( 'strtolower', $domains ), true );

				if ( ( 'allow' === $mode && ! $domain_match ) || ( 'deny' === $mode && $domain_match ) ) {
					Debug_Logger::log( 'login_denied', 'Email domain not authorized (pre-create check)', array( 'email' => $pre_email, 'domain' => $email_domain ) );
					wp_safe_redirect( oasso_login_error_url( __( 'Your email domain is not authorized for SSO access.', 'open-access-sso' ) ) );
					exit;
				}
			}
		}

		// Step 2: Find existing WordPress user.
		$user = $this->find_existing_user( $name_id, $attributes, $idp_slug );

		// Step 3: Auto-provision if no user found.
		if ( ! $user ) {
			$auto_create = oasso_get_setting( 'auto_create_users', true );

			if ( $auto_create ) {
				$user        = $this->create_user_from_saml( $name_id, $attributes, $idp_slug );
				$is_new_user = true;
			} else {
				// Auto-provisioning disabled — deny login. Capture the identity
				// so an administrator can link it to an existing account from
				// that user's profile.
				Account_Linker::record(
					$name_id,
					$idp_slug,
					$this->extract_email( $name_id, $attributes, $idp_slug ),
					array_keys( $attributes )
				);

				Debug_Logger::log(
					'login_denied',
					$this->describe_login_denial( $name_id, $idp_slug )
						. ' ' . __( 'Account creation is disabled for this site.', 'open-access-sso' ),
					array(
						'idp_slug' => $idp_slug,
						'name_id'  => $name_id,
					),
					true
				);
				wp_safe_redirect( oasso_login_error_url( __( 'No matching WordPress account found. Account creation is disabled.', 'open-access-sso' ) ) );
				exit;
			}
		}

		if ( ! $user instanceof \WP_User ) {
			// Say WHY, in both halves — which lookup missed and which creation
			// failure followed. This detail is for the DEBUG log only: it is a
			// diagnostic, not a security event, and naming the colliding
			// account to the visitor would be account enumeration.
			//
			// Forced, so it is recorded even with debug mode off — on a managed
			// host that is the state the site is usually in when a lockout is
			// first reported, and this log is the only observability there is.
			Account_Linker::record(
				$name_id,
				$idp_slug,
				$this->extract_email( $name_id, $attributes, $idp_slug ),
				array_keys( $attributes )
			);

			Debug_Logger::log(
				'login_denied',
				$this->describe_login_denial( $name_id, $idp_slug ),
				array_merge(
					array(
						'idp_slug'       => $idp_slug,
						'name_id'        => $name_id,
						'attribute_keys' => array_keys( $attributes ),
					),
					$this->create_context
				),
				true
			);
			wp_safe_redirect( oasso_login_error_url( __( 'Failed to create or retrieve user account.', 'open-access-sso' ) ) );
			exit;
		}

		// Step 5: Check allow-login filter.
		$allow = Hook_API::filter_allow_login( true, $user, $attributes, $idp_slug, $idp_config_arr );

		if ( ! $allow ) {
			Debug_Logger::log(
				'login_denied',
				'Login denied by site policy filter',
				array(
					'idp_slug' => $idp_slug,
					'email'    => $user->user_email,
				)
			);
			wp_safe_redirect( oasso_login_error_url( __( 'Login denied by site policy.', 'open-access-sso' ) ) );
			exit;
		}

		$user_id = $user->ID;

		// Step 6: Store SAML data as user meta.
		update_user_meta( $user_id, 'oasso_idp', $idp_slug );
		update_user_meta( $user_id, 'oasso_saml_attrs', $attributes );
		update_user_meta( $user_id, 'oasso_name_id', $name_id );
		update_user_meta( $user_id, 'oasso_session_index', $session_index );

		// Retained solely to serve as the RP-initiated logout id_token_hint;
		// handle_logout() deletes it the moment logout runs, so it never
		// outlives the session it authenticated. Only OIDC's complete_login()
		// returns this key, so the SAML path leaves it untouched.
		if ( ! empty( $sso_data['id_token'] ) ) {
			update_user_meta( $user_id, 'oasso_oidc_id_token', $sso_data['id_token'] );
		}

		// Step 7: Attribute mapping placeholder (Wave 3).
		/**
		 * Apply SAML attributes to the WordPress user profile.
		 *
		 * The Attribute_Mapper module hooks into this action in Wave 3
		 * to map SAML attributes to WordPress user fields and custom meta.
		 *
		 * @since 1.0.0
		 *
		 * @param \WP_User $user       The WordPress user object.
		 * @param array    $attributes Parsed SAML assertion attributes.
		 * @param string   $idp_slug   Slug of the Identity Provider.
		 */
		do_action( 'oasso_apply_attributes', $user, $attributes, $idp_slug, $idp_config_arr );

		// Step 8: Role mapping placeholder (Wave 3).
		/**
		 * Apply role mapping rules to the WordPress user.
		 *
		 * The Role_Mapper module hooks into this action in Wave 3
		 * to resolve and assign WordPress roles based on SAML attributes.
		 *
		 * @since 1.0.0
		 *
		 * @param \WP_User $user            The WordPress user object.
		 * @param array    $attributes      Parsed SAML assertion attributes.
		 * @param string   $idp_slug        Slug of the Identity Provider.
		 * @param array    $idp_config_arr  Full IdP configuration array.
		 */
		do_action( 'oasso_apply_roles', $user, $attributes, $idp_slug, $idp_config_arr );

		// Step 9: Log the user in.
		// Before issuing the new auth cookie, invalidate any existing session
		// tokens on this account. Without this, a session ID that a
		// pre-login attacker planted in the victim's browser (or that survives
		// from a prior session on a shared machine) would be silently promoted
		// to an authenticated session.
		$sessions = \WP_Session_Tokens::get_instance( $user_id );
		$sessions->destroy_all();

		wp_set_current_user( $user_id );
		wp_set_auth_cookie( $user_id, (bool) oasso_get_setting( 'sso_remember_me', false ) );

		Debug_Logger::log(
			'login_success',
			'User logged in via SSO',
			array(
				'idp_slug'    => $idp_slug,
				'email'       => $user->user_email,
				'is_new_user' => $is_new_user,
			)
		);

		// Step 10: Fire post-login action.
		Hook_API::fire_post_login( $user, $attributes, $is_new_user, $idp_slug, $idp_config_arr );

		// Step 11: Redirect to relay state or admin dashboard.
		// Validate against open redirect — relay_state came from the IdP round-trip.
		$redirect_to = ! empty( $relay_state )
			? wp_validate_redirect( $relay_state, admin_url() )
			: admin_url();

		// Never redirect back to wp-login.php after a successful SSO login.
		if ( false !== strpos( $redirect_to, 'wp-login.php' ) ) {
			$redirect_to = admin_url();
		}

		// Apply redirect URL filter (used by Redirect_Rules module and third-party code).
		$redirect_to = Hook_API::filter_redirect_url( $redirect_to, $user, $attributes, $idp_slug, $idp_config_arr );

		wp_safe_redirect( $redirect_to );
		exit;
	}

	/**
	 * @since      1.0.0
	 * @deprecated 3.0.0 Use process_sso_login().
	 *
	 * @param array  $saml_data   Validated SAML data.
	 * @param string $idp_slug    The IdP slug.
	 * @param string $relay_state Post-login redirect URL.
	 * @return void
	 */
	public function process_saml_login( array $saml_data, string $idp_slug, string $relay_state = '' ): void {
		$this->process_sso_login( $saml_data, $idp_slug, $relay_state );
	}

	/*
	|----------------------------------------------------------------------
	| Login Page Integration
	|----------------------------------------------------------------------
	*/

	/**
	 * Render SSO button(s) on the WordPress login form.
	 *
	 * Hooked to the `login_form` action. Outputs an anchor styled as a
	 * button for each enabled IdP, along with a visual separator.
	 *
	 * @since 1.0.0
	 *
	 * @return void
	 */
	public function render_sso_buttons(): void {
		if ( is_user_logged_in() ) {
			return;
		}

		$enabled_idps = $this->idp_config->get_enabled();

		if ( empty( $enabled_idps ) ) {
			return;
		}

		// Enqueue login page styles.
		wp_enqueue_style(
			'oasso-login',
			oasso_plugin_url( 'public/assets/css/oasso-login.css' ),
			array(),
			defined( 'OASSO_VERSION' ) ? OASSO_VERSION : '1.0.0'
		);

		$force_sso = oasso_get_setting( 'force_sso', false );
		$bypassed  = oasso_is_bypass_active();

		// When Force SSO is active (and not bypassed), hide the WordPress username/password form.
		// Attached to the already-enqueued 'oasso-login' handle so it prints with that stylesheet
		// through the WordPress styles API rather than a raw inline style block.
		if ( $force_sso && ! $bypassed ) {
			wp_add_inline_style( 'oasso-login', '#loginform > p, #loginform > .user-pass-wrap, #loginform .forgetmenot, #loginform .submit { display: none; } .oasso-sso-separator { display: none; }' );
		}

		// Preserve redirect_to so the SSO flow returns the user to their destination.
		$redirect_to = $this->read_validated_redirect_to( '' );

		echo '<div class="oasso-sso-buttons">';

		if ( ! $force_sso || $bypassed ) {
			echo '<div class="oasso-sso-separator"><span>' . esc_html__( '— or —', 'open-access-sso' ) . '</span></div>';
		}

		foreach ( $enabled_idps as $slug => $config ) {
			$name = ! empty( $config['name'] ) ? $config['name'] : $slug;
			$sso_url = $this->build_sso_initiation_url( (string) $slug, $redirect_to );

			// Button customization.
			$btn_text = ! empty( $config['button_text'] )
				? $config['button_text']
				/* translators: %s: IdP display name */
				: sprintf( __( 'Sign in with %s', 'open-access-sso' ), $name );

			// Build CSS value only (no attribute markup); attribute wrapping done at output time.
			$style = '';
			if ( ! empty( $config['button_bg_color'] ) ) {
				$bg    = $config['button_bg_color'];
				$style = sprintf( 'background-color:%s;border-color:%s;color:#fff;', $bg, $bg );
			}

			$icon_html = '';
			if ( ! empty( $config['button_icon_url'] ) ) {
				$icon_html = sprintf(
					'<img src="%s" alt="" class="oasso-btn-icon"> ',
					esc_url( $config['button_icon_url'] )
				);
			}

			printf(
				'<a href="%s" class="oasso-sso-button" style="%s">%s%s</a>',
				esc_url( $sso_url ),
				esc_attr( $style ),
				wp_kses_post( $icon_html ),
				esc_html( $btn_text )
			);
		}

		echo '</div>';
	}

	/*
	|----------------------------------------------------------------------
	| Force-SSO Credential Guards (A1 / CWE-287)
	|----------------------------------------------------------------------
	*/

	/**
	 * Register the Force-SSO credential-layer guards.
	 *
	 * Only registers when Force SSO is on (a stored, request-stable setting),
	 * so mixed-mode sites add no filters. The dynamic parts (emergency bypass,
	 * whether any IdP is enabled) are re-checked per request in
	 * force_sso_guard_active().
	 *
	 * @since 2.2.0
	 *
	 * @return void
	 */
	private function register_force_sso_auth_guards(): void {
		if ( ! oasso_get_setting( 'force_sso', false ) ) {
			return;
		}

		// Reject native username/password auth (interactive wp-login.php POST
		// and XML-RPC basic auth). Application Passwords use a different
		// authenticate hook and are handled by force_sso_disable_app_passwords().
		add_filter( 'wp_authenticate_user', array( $this, 'force_sso_reject_password_auth' ), 10, 1 );

		// Disable XML-RPC and Application Passwords unless explicitly re-enabled.
		add_filter( 'xmlrpc_enabled', array( $this, 'force_sso_disable_xmlrpc' ), 10, 1 );
		add_filter( 'wp_is_application_passwords_available', array( $this, 'force_sso_disable_app_passwords' ), 10, 1 );
	}

	/**
	 * Whether the Force-SSO credential guards should block this request.
	 *
	 * True when Force SSO is on, at least one IdP is enabled (so toggling
	 * Force SSO with no IdP configured cannot hard-lock the operator out), and
	 * no emergency bypass is active (OASSO_BYPASS constant, signed cookie, or
	 * the secret bypass key — the same predicate the other enforcement sites use).
	 *
	 * @since 2.2.0
	 *
	 * @return bool
	 */
	private function force_sso_guard_active(): bool {
		if ( ! oasso_get_setting( 'force_sso', false ) ) {
			return false;
		}
		if ( empty( $this->idp_config->get_enabled() ) ) {
			return false;
		}
		if ( oasso_is_bypass_active() ) {
			return false;
		}
		return true;
	}

	/**
	 * `wp_authenticate_user` filter: reject native username/password auth under
	 * Force SSO.
	 *
	 * Fires only on the username/password path (interactive login + XML-RPC
	 * basic auth) — never for Application Passwords, cookie auth, or the
	 * plugin's own SSO (which sets the auth cookie directly). XML-RPC requests
	 * are exempted when the operator ticked force_sso_allow_xmlrpc.
	 *
	 * @since 2.2.0
	 *
	 * @param \WP_User|\WP_Error|mixed $user User (or error) from earlier filters.
	 *
	 * @return \WP_User|\WP_Error|mixed
	 */
	public function force_sso_reject_password_auth( $user ) {
		if ( ! $this->force_sso_guard_active() ) {
			return $user;
		}

		// XML-RPC basic auth is allowed only when the operator opted in.
		if ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST && oasso_get_setting( 'force_sso_allow_xmlrpc', false ) ) {
			return $user;
		}

		return new \WP_Error(
			'oasso_force_sso',
			__( 'Password sign-in is disabled. Please sign in through your organization\'s single sign-on.', 'open-access-sso' )
		);
	}

	/**
	 * `xmlrpc_enabled` filter: disable XML-RPC under Force SSO unless opted in.
	 *
	 * @since 2.2.0
	 *
	 * @param bool $enabled Whether XML-RPC is currently enabled.
	 *
	 * @return bool
	 */
	public function force_sso_disable_xmlrpc( $enabled ): bool {
		if ( $this->force_sso_guard_active() && ! oasso_get_setting( 'force_sso_allow_xmlrpc', false ) ) {
			return false;
		}
		return (bool) $enabled;
	}

	/**
	 * `wp_is_application_passwords_available` filter: disable Application
	 * Passwords under Force SSO unless opted in.
	 *
	 * @since 2.2.0
	 *
	 * @param bool $available Whether Application Passwords are currently available.
	 *
	 * @return bool
	 */
	public function force_sso_disable_app_passwords( $available ): bool {
		if ( $this->force_sso_guard_active() && ! oasso_get_setting( 'force_sso_allow_app_passwords', false ) ) {
			return false;
		}
		return (bool) $available;
	}

	/**
	 * Display SAML SSO error messages on the login page.
	 *
	 * Hooked to the `login_message` filter. Renders a styled error message
	 * when a valid, plugin-signed `oasso_error` token is present (validated
	 * via oasso_verify_login_error_token()).
	 *
	 * @since 1.0.0
	 *
	 * @param string $message Existing login message HTML.
	 *
	 * @return string Modified login message HTML.
	 */
	public function render_login_error( string $message ): string {
		$error = oasso_verify_login_error_token();
		if ( null === $error ) {
			return $message;
		}

		$message .= '<div id="login_error" class="notice notice-error">';
		$message .= '<strong>' . esc_html__( 'SSO Error:', 'open-access-sso' ) . '</strong> ';
		$message .= esc_html( $error );
		$message .= '</div>';

		return $message;
	}

	/*
	|----------------------------------------------------------------------
	| Force SSO
	|----------------------------------------------------------------------
	*/

	/**
	 * Redirect wp-login.php to the IdP when Force SSO is enabled.
	 *
	 * Hooked to `login_init`. Allows certain actions through (logout,
	 * password reset, post-password forms, and error display) so that
	 * essential WordPress login functionality is not broken.
	 *
	 * @since 1.0.0
	 *
	 * @return void
	 */
	public function handle_force_sso_login_page(): void {
		if ( ! oasso_get_setting( 'force_sso', false ) ) {
			return;
		}

		// Allow specific wp-login.php actions through (used by both the
		// logged-in and unauthenticated branches below). Same allow-list as
		// before — `register` is intentionally absent so force_sso sites
		// can't be opened to self-registration.
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$action          = isset( $_REQUEST['action'] ) ? sanitize_key( $_REQUEST['action'] ) : 'login';
		$allowed_actions = array( 'logout', 'postpass', 'lostpassword', 'rp', 'resetpass' );

		// Already-logged-in users have no business on the password form.
		// WP's default wp-login.php renders the login fields even for
		// authenticated users, which is confusing on an SSO-only site and
		// invites them to re-enter org credentials into a local form.
		// Bounce them to admin (or the validated redirect_to) — except for
		// the carve-out actions, which are legitimate even when logged in
		// (logout especially: without the carve-out, users can't log out).
		if ( is_user_logged_in() ) {
			if ( in_array( $action, $allowed_actions, true ) ) {
				return;
			}

			// phpcs:disable WordPress.Security.NonceVerification.Recommended -- wp-login.php GET; no nonce on initial page load. URL validated by wp_validate_redirect().
			$redirect_to = isset( $_GET['redirect_to'] )
				? wp_validate_redirect( esc_url_raw( wp_unslash( $_GET['redirect_to'] ) ), admin_url() )
				: admin_url();
			// phpcs:enable WordPress.Security.NonceVerification.Recommended

			wp_safe_redirect( $redirect_to );
			exit;
		}

		// Emergency bypass via constant, cookie, or ?oasso_bypass_key query param.
		if ( oasso_is_bypass_active() ) {
			return;
		}

		// Allow a plugin-signed, unexpired SSO error to display on wp-login.php
		// so a real SSO failure does not immediately bounce back to the IdP in a
		// loop. A raw/forged/expired oasso_error param is ignored — only a token
		// this plugin signed suppresses the force-redirect.
		if ( null !== oasso_verify_login_error_token() ) {
			return;
		}

		if ( in_array( $action, $allowed_actions, true ) ) {
			return;
		}

		$enabled_idps = $this->idp_config->get_enabled();

		if ( empty( $enabled_idps ) ) {
			return; // No IdPs configured — show normal wp-login.
		}

		$redirect_to = $this->read_validated_redirect_to( admin_url() );

		// Single IdP — auto-redirect to it.
		if ( count( $enabled_idps ) === 1 ) {
			$sso_url = $this->build_sso_initiation_url( (string) array_key_first( $enabled_idps ), $redirect_to );
			wp_safe_redirect( $sso_url );
			exit;
		}

		// Multiple IdPs — render an IdP chooser screen.
		$this->render_idp_chooser( $enabled_idps, $redirect_to );
		exit;
	}

	/**
	 * Register and enqueue the stylesheet shared by the standalone auth pages.
	 *
	 * The chooser and confirmation pages are complete HTML documents emitted
	 * outside the normal wp_head()/wp_footer() pipeline, so the style is
	 * enqueued here and printed explicitly via wp_print_styles() in each page
	 * head — using the WordPress styles API rather than a raw <link> tag.
	 *
	 * @since 2.0.4
	 *
	 * @return void
	 */
	private function enqueue_auth_page_style(): void {
		wp_enqueue_style(
			'oasso-auth-pages',
			oasso_plugin_url( 'public/assets/css/oasso-auth-pages.css' ),
			array(),
			defined( 'OASSO_VERSION' ) ? OASSO_VERSION : '1.0.0'
		);
	}

	/**
	 * Render a standalone IdP chooser page.
	 *
	 * Used when Force SSO is active and multiple IdPs are configured.
	 * Outputs a minimal branded page with one SSO button per IdP.
	 *
	 * @since 1.0.0
	 *
	 * @param array  $enabled_idps Associative array of [ slug => config ] for enabled IdPs.
	 * @param string $redirect_to  URL to redirect to after SSO login.
	 *
	 * @return void
	 */
	private function render_idp_chooser( array $enabled_idps, string $redirect_to = '' ): void {
		$site_name = get_bloginfo( 'name', 'display' );
		$this->enqueue_auth_page_style();
		?>
		<!DOCTYPE html>
		<html <?php language_attributes(); ?>>
		<head>
			<meta charset="<?php bloginfo( 'charset' ); ?>" />
			<meta name="viewport" content="width=device-width, initial-scale=1.0" />
			<title><?php
			/* translators: %s: WordPress site name (the blog/site title) */
			echo esc_html( sprintf( __( 'Sign In — %s', 'open-access-sso' ), $site_name ) );
			?></title>
			<?php
			// Standalone HTML page with no wp_head() call: explicitly print the
			// style that was enqueued above, through WordPress's styles pipeline.
			wp_print_styles( 'oasso-auth-pages' );
			?>
		</head>
		<body>
			<div class="oasso-chooser">
				<h1><?php echo esc_html( $site_name ); ?></h1>
				<p><?php esc_html_e( 'Select your identity provider to sign in:', 'open-access-sso' ); ?></p>
				<?php foreach ( $enabled_idps as $slug => $config ) :
					$name = ! empty( $config['name'] ) ? $config['name'] : $slug;
					$sso_url = $this->build_sso_initiation_url( (string) $slug, $redirect_to );
				?>
					<a href="<?php echo esc_url( $sso_url ); ?>" class="oasso-chooser-btn">
						<?php
						/* translators: %s: IdP display name shown on the chooser button */
						echo esc_html( sprintf( __( 'Sign in with %s', 'open-access-sso' ), $name ) );
						?>
					</a>
				<?php endforeach; ?>
			</div>
		</body>
		</html>
		<?php
	}

	/**
	 * The validated `redirect_to` from the current request, or `$default`.
	 *
	 * One reader for every login-screen renderer, so none of them can skip
	 * wp_validate_redirect() again (render_sso_confirmation() did until 3.1.1).
	 *
	 * @since 3.1.1
	 *
	 * @param string $default Returned when the parameter is absent or off-site.
	 *
	 * @return string
	 */
	private function read_validated_redirect_to( string $default ): string {
		// phpcs:disable WordPress.Security.NonceVerification.Recommended -- wp-login.php GET; no nonce on initial page load. URL validated by wp_validate_redirect().
		if ( ! isset( $_GET['redirect_to'] ) ) {
			return $default;
		}

		return (string) wp_validate_redirect( esc_url_raw( wp_unslash( $_GET['redirect_to'] ) ), $default );
		// phpcs:enable WordPress.Security.NonceVerification.Recommended
	}

	/**
	 * The nonce-protected URL that starts an SSO login.
	 *
	 * Core's add_query_arg() emits a new argument's value verbatim, so a
	 * `redirect_to` carrying `&` used to be cut at the first `&`, with the
	 * remainder parsed as sibling parameters. Encode here, once, for every
	 * caller — the same pattern Shortcodes::render_login_button() already used.
	 *
	 * @since 3.1.1
	 *
	 * @param string $idp_slug    IdP to start with; '' lets the SSO endpoint choose.
	 * @param string $redirect_to Already-validated destination; '' to omit.
	 *
	 * @return string
	 */
	private function build_sso_initiation_url( string $idp_slug, string $redirect_to = '' ): string {
		$args = array( 'oasso_sso' => '1' );

		if ( '' !== $idp_slug ) {
			$args['idp'] = rawurlencode( $idp_slug );
		}
		if ( '' !== $redirect_to ) {
			$args['redirect_to'] = rawurlencode( $redirect_to );
		}

		$args['_oasso_nonce'] = wp_create_nonce( 'oasso-sso-initiate' );

		return add_query_arg( $args, site_url( '/' ) );
	}

	/**
	 * Render a CSRF confirmation page for SSO initiation without a nonce.
	 *
	 * Shown when a user arrives at `?oasso_sso=1` via a deep link or bookmark
	 * that lacks a valid nonce. Presents a button with a fresh nonce so the
	 * user can confirm their intent.
	 *
	 * @since 1.4.1
	 *
	 * @param string $idp_slug The IdP slug from the original request.
	 *
	 * @return void
	 */
	private function render_sso_confirmation( string $idp_slug ): void {
		// Until 3.1.1 this was the one renderer that skipped wp_validate_redirect().
		$sso_url   = $this->build_sso_initiation_url( $idp_slug, $this->read_validated_redirect_to( '' ) );
		$site_name = get_bloginfo( 'name', 'display' );
		$this->enqueue_auth_page_style();
		?>
		<!DOCTYPE html>
		<html <?php language_attributes(); ?>>
		<head>
			<meta charset="<?php bloginfo( 'charset' ); ?>">
			<meta name="viewport" content="width=device-width, initial-scale=1">
			<title><?php echo esc_html( $site_name ); ?> — <?php esc_html_e( 'Sign In', 'open-access-sso' ); ?></title>
			<?php
			// Standalone HTML page with no wp_head() call: explicitly print the
			// style that was enqueued above, through WordPress's styles pipeline.
			wp_print_styles( 'oasso-auth-pages' );
			?>
		</head>
		<body>
			<div class="oasso-confirm">
				<h1><?php echo esc_html( $site_name ); ?></h1>
				<p><?php esc_html_e( 'Click the button below to continue to single sign-on.', 'open-access-sso' ); ?></p>
				<a href="<?php echo esc_url( $sso_url ); ?>" class="oasso-confirm-btn">
					<?php esc_html_e( 'Continue to Sign In', 'open-access-sso' ); ?>
				</a>
			</div>
		</body>
		</html>
		<?php
	}

	/*
	|----------------------------------------------------------------------
	| Front-end UI
	|----------------------------------------------------------------------
	*/

	/**
	 * Hide the WP admin bar for users whose only role is `subscriber`.
	 *
	 * Honors the `hide_admin_bar_subscribers` setting (dashboard checkbox
	 * at General Settings → "Hide the WordPress admin bar for subscriber-only
	 * users"). Hooked to `after_setup_theme` so the call to
	 * `show_admin_bar( false )` runs early enough to suppress the bar on
	 * the front-end.
	 *
	 * Pre-1.5.5 this lived in the Admin module, whose `is_available()`
	 * returns `is_admin()` — so the hook was never registered on a
	 * front-end request, and the setting had no effect on production
	 * installs. (The test-env baseline coincidentally set
	 * `show_admin_bar_front=true` on test users, masking the bug under
	 * automated tests.)
	 *
	 * @since 1.5.5
	 *
	 * @return void
	 */
	public function maybe_hide_admin_bar(): void {
		if ( ! oasso_get_setting( 'hide_admin_bar_subscribers', false ) ) {
			return;
		}

		if ( ! is_user_logged_in() ) {
			return;
		}

		$user = wp_get_current_user();
		if ( count( $user->roles ) === 1 && in_array( 'subscriber', $user->roles, true ) ) {
			show_admin_bar( false );
		}
	}

	/*
	|----------------------------------------------------------------------
	| Logout / SLO
	|----------------------------------------------------------------------
	*/

	/**
	 * Handle SP-initiated Single Logout (SLO) when a user logs out of WordPress.
	 *
	 * Hooked to `wp_logout`, at a priority Audit_Log::on_logout() (priority 5)
	 * is deliberately ordered ahead of — see that method's docblock — so the
	 * `logout` audit row for this user is already written by the time either
	 * branch below can `exit()` mid-request.
	 *
	 * By the time this fires, WordPress has already destroyed the local
	 * session and cleared the auth cookie (wp_logout() does that BEFORE
	 * firing the `wp_logout` action). Both branches below only ever build a
	 * redirect to the provider to end ITS session too; a failure in either
	 * is caught and logged rather than left to disrupt the WordPress logout
	 * that has already happened.
	 *
	 * @since 1.0.0
	 * @since 3.0.0 Added the OIDC RP-initiated logout branch, dispatched
	 *              through Protocol_Registry so this method needs no
	 *              per-protocol knowledge beyond the initial split.
	 *
	 * @param int $user_id The ID of the user logging out.
	 *
	 * @return void
	 */
	public function handle_logout( $user_id = 0 ): void {
		// WP 6.0+ always passes $user_id to the wp_logout action.
		// Do not fall back to get_current_user_id() — it returns 0 after cookie clearing.
		if ( empty( $user_id ) ) {
			return;
		}

		$idp_slug = get_user_meta( $user_id, 'oasso_idp', true );

		if ( empty( $idp_slug ) ) {
			return;
		}

		$engine = Protocol_Registry::for_idp( $idp_slug );

		// OIDC has its own contract (start_logout() may legitimately return
		// no redirect at all) and its own hint to clean up, so it gets its
		// own branch rather than being folded into the SAML-shaped code
		// below, which keys off `slo_url` — a config key OIDC configs don't
		// have.
		if ( $engine instanceof Protocol_Engine && 'oidc' === $engine->get_protocol() ) {
			$this->handle_oidc_logout( $engine, $idp_slug, (int) $user_id );
			return;
		}

		$config = $this->idp_config->get( $idp_slug );

		if ( null === $config || empty( $config['slo_url'] ) ) {
			return;
		}

		$name_id       = get_user_meta( $user_id, 'oasso_name_id', true );
		$session_index = get_user_meta( $user_id, 'oasso_session_index', true );

		// Clean up SAML user meta.
		delete_user_meta( $user_id, 'oasso_session_index' );

		try {
			$saml_sp     = new SAML_SP();
			$relay_state = $this->get_logout_return_url();
			$result      = $saml_sp->create_logout_request( $idp_slug, $name_id, $session_index, $relay_state );

			if ( ! empty( $result['url'] ) && 'redirect' === ( $result['binding'] ?? '' ) ) {
				wp_redirect( $result['url'] ); // phpcs:ignore WordPress.Security.SafeRedirect.wp_redirect_wp_redirect -- IdP URL is external.
				exit;
			}

			if ( ! empty( $result['form'] ) && 'post' === ( $result['binding'] ?? '' ) ) {
				echo $result['form']; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Pre-built SAML form.
				exit;
			}
		} catch ( \Exception $e ) {
			// SLO failure should not prevent WordPress logout.
			Debug_Logger::log( 'slo_error', $e->getMessage() );
		}
	}

	/**
	 * RP-initiated logout for an OIDC-protocol IdP.
	 *
	 * The OIDC mirror of the SAML branch in handle_logout(): both only ever
	 * try to end the provider's session after WordPress has already ended
	 * its own. They differ in one deliberate way — start_logout() here may
	 * return an empty array rather than throw when the OP simply offers no
	 * end_session_endpoint, per {@see Protocol_Engine::start_logout()}'s
	 * documented contract. That is not a failure, so it produces no
	 * Debug_Logger entry: there is nowhere to redirect to, and the user is
	 * already signed out locally.
	 *
	 * @since 3.0.0
	 *
	 * @param Protocol_Engine $engine   The OIDC engine handling this IdP.
	 * @param string          $idp_slug The IdP slug.
	 * @param int             $user_id  The user who was just logged out locally.
	 *
	 * @return void Exits after redirect, if a redirect is issued.
	 */
	private function handle_oidc_logout( Protocol_Engine $engine, string $idp_slug, int $user_id ): void {
		// The raw ID token is retained only to serve as the id_token_hint
		// below; it must not outlive the session it authenticated, so it is
		// deleted here regardless of what happens next.
		$id_token = (string) get_user_meta( $user_id, 'oasso_oidc_id_token', true );
		delete_user_meta( $user_id, 'oasso_oidc_id_token' );

		try {
			$logout = $engine->start_logout(
				$idp_slug,
				array(
					'id_token'    => $id_token,
					// Deliberately NOT get_logout_return_url() (the referer)
					// here — do not "fix" this to match the SAML branch
					// above. RP-Initiated Logout requires
					// post_logout_redirect_uri to be an EXACT match against
					// what the admin registered at the OP, and
					// admin/views/partials/idp-fields-oidc.php tells the
					// admin to register home_url('/') — a stable value,
					// unlike the referer (typically wp-admin/ when logging
					// out from the admin bar), which the admin was never
					// told to register at all. Sending anything else makes
					// Okta, Entra, Keycloak and NAM all reject the request:
					// the user is signed out of WordPress locally but lands
					// on the provider's error page instead of completing
					// RP-initiated logout. SAML's RelayState, in the branch
					// above, legitimately wants the referer — that is a
					// different mechanism with no exact-match requirement —
					// so get_logout_return_url() itself must not change.
					'relay_state' => home_url( '/' ),
				)
			);

			if ( ! empty( $logout['url'] ) && 'redirect' === ( $logout['binding'] ?? '' ) ) {
				wp_redirect( $logout['url'] ); // phpcs:ignore WordPress.Security.SafeRedirect.wp_redirect_wp_redirect -- OP URL is external.
				exit;
			}
		} catch ( \Exception $e ) {
			// A genuinely unusable configuration (e.g. a non-HTTPS
			// end_session_endpoint) must not block the WordPress logout
			// that has already happened.
			Debug_Logger::log( 'slo_error', $e->getMessage() );
		}
	}

	/**
	 * Handle IdP-initiated Single Logout.
	 *
	 * Triggered when `?oasso_slo=1` is in the URL with a SAMLRequest
	 * (IdP sends a LogoutRequest) or SAMLResponse (IdP responds to our
	 * SP-initiated LogoutRequest).
	 *
	 * @since 1.0.0
	 *
	 * @throws \RuntimeException If SAML processing fails (caught internally).
	 *
	 * @return void
	 */
	private function handle_idp_slo(): void {
		$saml_sp = new SAML_SP();

		// phpcs:disable WordPress.Security.NonceVerification.Missing, WordPress.Security.NonceVerification.Recommended

		// Case 1: IdP sends a LogoutResponse (reply to our SP-initiated request).
		// Every message parameter is read as a string or not at all: a request
		// can send `SAMLRequest[]=…`, PHP then hands over an array, and an array
		// passed on as the message ended in an uncaught TypeError (HTTP 500).
		$response_b64    = isset( $_POST['SAMLResponse'] ) && is_string( $_POST['SAMLResponse'] ) ? preg_replace( '/[^A-Za-z0-9+\/=]/', '', wp_unslash( $_POST['SAMLResponse'] ) ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Base64 SAML data requires custom sanitizer; sanitize_text_field corrupts newlines.
		$response_binding = 'post';
		if ( empty( $response_b64 ) ) {
			$response_b64    = isset( $_GET['SAMLResponse'] ) && is_string( $_GET['SAMLResponse'] ) ? preg_replace( '/[^A-Za-z0-9+\/=]/', '', wp_unslash( $_GET['SAMLResponse'] ) ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Base64 SAML data requires custom sanitizer; sanitize_text_field corrupts newlines.
			$response_binding = 'redirect';
		}

		if ( ! empty( $response_b64 ) ) {
			// Just validate — the user is already logged out from WP side.
			try {
				$idp_slug = $this->determine_idp_from_issuer( $response_b64, $response_binding );
				if ( empty( $idp_slug ) ) {
					$idp_slug = $this->determine_idp_for_slo();
				}
				// For the redirect binding the IdP's signature is in the URL.
				$resp_relay   = 'redirect' === $response_binding && isset( $_GET['RelayState'] ) && is_string( $_GET['RelayState'] ) ? sanitize_text_field( wp_unslash( $_GET['RelayState'] ) ) : '';
				$resp_sig_alg = 'redirect' === $response_binding && isset( $_GET['SigAlg'] ) && is_string( $_GET['SigAlg'] ) ? sanitize_text_field( wp_unslash( $_GET['SigAlg'] ) ) : '';
				$resp_sig     = 'redirect' === $response_binding && isset( $_GET['Signature'] ) && is_string( $_GET['Signature'] ) ? sanitize_text_field( wp_unslash( $_GET['Signature'] ) ) : '';
				$saml_sp->process_logout_response( $response_b64, $idp_slug, $response_binding, $resp_relay, $resp_sig_alg, $resp_sig );
			} catch ( \Exception $e ) {
				Debug_Logger::log( 'slo_response_error', $e->getMessage() );
			}
			// RelayState from where the message came from, as in Case 2; $_REQUEST
			// let a POST body replace the value in a signed URL. Whatever it is,
			// redirect_after_logout() only ever follows it within this site.
			$relay_source = 'redirect' === $response_binding ? $_GET : $_POST;
			$relay_state  = isset( $relay_source['RelayState'] ) && is_string( $relay_source['RelayState'] ) ? sanitize_text_field( wp_unslash( $relay_source['RelayState'] ) ) : '';
			$this->redirect_after_logout( $relay_state );
			exit;
		}

		// Case 2: IdP sends a LogoutRequest (IdP-initiated logout).
		$request_b64 = isset( $_POST['SAMLRequest'] ) && is_string( $_POST['SAMLRequest'] ) ? preg_replace( '/[^A-Za-z0-9+\/=]/', '', wp_unslash( $_POST['SAMLRequest'] ) ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Base64 SAML data requires custom sanitizer; sanitize_text_field corrupts newlines.
		$binding     = 'post';
		if ( empty( $request_b64 ) ) {
			$request_b64 = isset( $_GET['SAMLRequest'] ) && is_string( $_GET['SAMLRequest'] ) ? preg_replace( '/[^A-Za-z0-9+\/=]/', '', wp_unslash( $_GET['SAMLRequest'] ) ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Base64 SAML data requires custom sanitizer; sanitize_text_field corrupts newlines.
			$binding     = 'redirect';
		}

		if ( ! empty( $request_b64 ) ) {
			// RelayState travels with the message: from the URL for the redirect
			// binding (where the signature covers it), from the body for POST.
			// Reading $_REQUEST let a POST body override the signed URL value.
			$relay_source  = 'redirect' === $binding ? $_GET : $_POST;
			$relay_state   = isset( $relay_source['RelayState'] ) && is_string( $relay_source['RelayState'] ) ? sanitize_text_field( wp_unslash( $relay_source['RelayState'] ) ) : '';
			$sig_alg       = isset( $_GET['SigAlg'] ) && is_string( $_GET['SigAlg'] ) ? sanitize_text_field( wp_unslash( $_GET['SigAlg'] ) ) : '';
			$signature_b64 = isset( $_GET['Signature'] ) && is_string( $_GET['Signature'] ) ? sanitize_text_field( wp_unslash( $_GET['Signature'] ) ) : '';

			$response_data = $this->process_inbound_logout_request( $saml_sp, $request_b64, $binding, $relay_state, $sig_alg, $signature_b64 );

			if ( is_array( $response_data ) ) {
				if ( 'post' === ( $response_data['binding'] ?? '' ) && ! empty( $response_data['form'] ) ) {
					echo $response_data['form']; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Pre-escaped HTML form.
					exit;
				}
				if ( ! empty( $response_data['url'] ) ) {
					wp_redirect( $response_data['url'] ); // phpcs:ignore WordPress.Security.SafeRedirect.wp_redirect_wp_redirect -- Redirect to IdP SLO URL.
					exit;
				}
			}

			$this->redirect_after_logout();
			exit;
		}

		// phpcs:enable

		// No SAMLRequest or SAMLResponse — just redirect home.
		$this->redirect_after_logout();
		exit;
	}

	/**
	 * Handle an IdP-initiated LogoutRequest: validate it, end the matched
	 * user's sessions, and build the LogoutResponse the IdP expects.
	 *
	 * Extracted from handle_idp_slo() in 3.1.1 so it can be unit-tested — the
	 * caller owns every echo/redirect/exit, this method only returns. Behaviour
	 * is unchanged: a rejected request logs `slo_request_error` and yields
	 * null; a response that cannot be built logs `slo_response_error` and
	 * yields null; both fall through to redirect_after_logout() in the caller.
	 *
	 * @since 3.1.1
	 *
	 * @param SAML_SP $saml_sp       Engine (injectable for tests).
	 * @param string  $request_b64   Base64 SAMLRequest as received.
	 * @param string  $binding       'post' or 'redirect'.
	 * @param string  $relay_state   RelayState as received.
	 * @param string  $sig_alg       Redirect-binding SigAlg, if any.
	 * @param string  $signature_b64 Redirect-binding Signature, if any.
	 *
	 * @return array|null create_logout_response() data, or null.
	 */
	private function process_inbound_logout_request( SAML_SP $saml_sp, string $request_b64, string $binding, string $relay_state, string $sig_alg, string $signature_b64 ): ?array {
		try {
			$idp_slug = $this->determine_idp_from_issuer( $request_b64, $binding );
			if ( empty( $idp_slug ) ) {
				$idp_slug = $this->determine_idp_for_slo();
			}

			$result  = $saml_sp->process_logout_request( $request_b64, $idp_slug, $binding, $relay_state, $sig_alg, $signature_b64 );
			$name_id = $result['name_id'] ?? '';

			// Find and log out the WP user with this NameID, scoped to the
			// IdP that signed the request (see find_user_for_logout()).
			if ( ! empty( $name_id ) ) {
				$user = $this->find_user_for_logout( $name_id, $idp_slug );

				if ( $user instanceof \WP_User ) {
					$sessions = \WP_Session_Tokens::get_instance( $user->ID );
					$sessions->destroy_all();
					delete_user_meta( $user->ID, 'oasso_session_index' );
				} else {
					$this->log_logout_no_match( $idp_slug );
				}
			}

			// If current user is logged in, destroy their session too.
			if ( is_user_logged_in() ) {
				wp_logout();
			}

			// Send LogoutResponse back to the IdP to complete SLO.
			$request_id = $result['request_id'] ?? '';
			if ( ! empty( $idp_slug ) && ! empty( $request_id ) ) {
				try {
					return $saml_sp->create_logout_response( $idp_slug, $request_id, $relay_state );
				} catch ( \Exception $e ) {
					Debug_Logger::log( 'slo_response_error', $e->getMessage() );
				}
			}
		} catch ( \Exception $e ) {
			Debug_Logger::log( 'slo_request_error', $e->getMessage() );
		}

		return null;
	}

	/**
	 * Resolve the WordPress user an inbound LogoutRequest refers to.
	 *
	 * Scoped by IdP for the same reason find_existing_user() is: a NameID is
	 * only meaningful within the Identity Provider that issued it, so one IdP
	 * must never be able to terminate sessions for a user linked via another.
	 *
	 * @since 3.0.1
	 *
	 * @param string $name_id  NameID from the validated LogoutRequest.
	 * @param string $idp_slug Slug of the IdP whose certificate validated it.
	 *
	 * @return \WP_User|null The matching user, or null when none matches.
	 */
	private function find_user_for_logout( string $name_id, string $idp_slug ): ?\WP_User {
		if ( '' === $name_id || '' === $idp_slug ) {
			return null;
		}

		$users = get_users(
			array(
				// phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_query
				'meta_query' => array(
					'relation' => 'AND',
					array(
						'key'   => 'oasso_name_id',
						'value' => $name_id,
					),
					array(
						'key'   => 'oasso_idp',
						'value' => $idp_slug,
					),
				),
				'number'     => 1,
			)
		);

		return ! empty( $users ) ? $users[0] : null;
	}

	/**
	 * Record an inbound LogoutRequest that matched no local session.
	 *
	 * The NameID is deliberately omitted: this path is reachable by anyone who
	 * can get a signed LogoutRequest to the endpoint, and on a managed host the
	 * debug log is the operator's only diagnostic channel. For the same reason
	 * the entry is not force-written — the log is capped at 200 entries, so a
	 * repeatable external trigger must not be able to evict useful history.
	 *
	 * @since 3.0.1
	 *
	 * @param string $idp_slug Slug of the IdP that sent the LogoutRequest.
	 *
	 * @return void
	 */
	private function log_logout_no_match( string $idp_slug ): void {
		Debug_Logger::log(
			'slo_no_match',
			__( 'An inbound logout request matched no local session for this Identity Provider.', 'open-access-sso' ),
			array( 'idp_slug' => $idp_slug )
		);
	}

	/**
	 * Determine the IdP slug for SLO by checking the current user's meta.
	 *
	 * @since 1.0.0
	 *
	 * @return string The IdP slug, or empty string if unknown.
	 */
	private function determine_idp_for_slo(): string {
		if ( is_user_logged_in() ) {
			$slug = get_user_meta( get_current_user_id(), 'oasso_idp', true );
			if ( ! empty( $slug ) ) {
				return $slug;
			}
		}

		// Fall back to the first enabled IdP.
		$enabled = $this->idp_config->get_enabled();
		if ( ! empty( $enabled ) ) {
			return array_key_first( $enabled );
		}

		return '';
	}

	/**
	 * Determine IdP slug from a SAML message's Issuer element.
	 *
	 * @since 1.2.2
	 *
	 * @param string $saml_b64 Base64-encoded SAML message.
	 * @param string $binding  'post' or 'redirect'.
	 *
	 * @return string IdP slug, or empty string if not found.
	 */
	private function determine_idp_from_issuer( string $saml_b64, string $binding ): string {
		// Reject an oversized message before decode/parse work (DoS guard). This is
		// best-effort issuer detection, so an oversized message yields no IdP.
		if ( oasso_saml_message_too_large( $saml_b64 ) ) {
			return '';
		}

		$xml = base64_decode( $saml_b64, true ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode
		if ( false === $xml ) {
			return '';
		}

		if ( 'redirect' === $binding ) {
			// Inflate with a bounded output buffer so a decompression bomb cannot
			// exhaust memory before we have even identified the IdP.
			$inflated = oasso_gzinflate_safely( $xml );
			if ( false !== $inflated ) {
				$xml = $inflated;
			}
		}

		// Parse via the shared hardened helper, which rejects DOCTYPE/DTD
		// declarations (internal-entity-expansion DoS) in addition to libxml's
		// external-entity defenses. See oasso_parse_xml_safely() in includes/helpers.php.
		try {
			$doc = oasso_parse_xml_safely( $xml );
		} catch ( \RuntimeException $e ) {
			return '';
		}

		$xpath = new \DOMXPath( $doc );
		$xpath->registerNamespace( 'saml', 'urn:oasis:names:tc:SAML:2.0:assertion' );
		$issuers = $xpath->query( '//saml:Issuer' );

		if ( 0 === $issuers->length ) {
			return '';
		}

		$issuer_entity = trim( $issuers->item( 0 )->textContent );

		// Look up IdP by entity ID.
		$all_idps = $this->idp_config->list_all();
		foreach ( $all_idps as $slug => $config ) {
			if ( is_array( $config ) && ( $config['entity_id'] ?? '' ) === $issuer_entity ) {
				return $slug;
			}
		}

		return '';
	}

	/*
	|----------------------------------------------------------------------
	| Private Helpers
	|----------------------------------------------------------------------
	*/

	/**
	 * Find an existing WordPress user from SAML data.
	 *
	 * Searches by email address first (from NameID or email attribute),
	 * then falls back to the `oasso_name_id` user meta.
	 *
	 * @since 1.0.0
	 *
	 * @param string $name_id    The SAML NameID value.
	 * @param array  $attributes The SAML assertion attributes.
	 *
	 * @return \WP_User|null The matching user, or null if not found.
	 */
	private function find_existing_user( string $name_id, array $attributes, string $idp_slug = '' ): ?\WP_User {
		$this->lookup_note = '';

		// PRIMARY: match on the stable SAML NameID scoped to this IdP.
		// Using NameID+IdP as the identity key prevents one IdP from
		// impersonating a user that was linked via a different IdP.
		if ( ! empty( $name_id ) && ! empty( $idp_slug ) ) {
			$users = get_users(
				array(
					// phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_query
					'meta_query' => array(
						'relation' => 'AND',
						array(
							'key'   => 'oasso_name_id',
							'value' => $name_id,
						),
						array(
							'key'   => 'oasso_idp',
							'value' => $idp_slug,
						),
					),
					'number'     => 1,
				)
			);

			if ( ! empty( $users ) ) {
				return $users[0];
			}
		}

		// FALLBACK: link by email. Disabled by default because a compromised or
		// untrusted IdP could assert an existing WP user's email and take over
		// their account. Sites that want first-login onboarding by email must
		// opt in via the "link_existing_by_email" setting.
		if ( ! oasso_get_setting( 'link_existing_by_email', false ) ) {
			$this->lookup_note = __( 'No WordPress user carries this NameID for this Identity Provider, and "link existing users by email" is off. Link the account from the SSO Identity section on its profile.', 'open-access-sso' );
			return null;
		}

		$email = $this->extract_email( $name_id, $attributes, $idp_slug );
		if ( empty( $email ) ) {
			$this->lookup_note = __( 'No WordPress user carries this NameID for this Identity Provider, and no email address could be resolved from the assertion to match one by email.', 'open-access-sso' );
			return null;
		}

		$candidate = get_user_by( 'email', $email );
		if ( ! $candidate instanceof \WP_User ) {
			$this->lookup_note = sprintf(
				/* translators: %s: the email address asserted by the Identity Provider. */
				__( 'No WordPress user carries this NameID for this Identity Provider, and no account holds the asserted email address (%s).', 'open-access-sso' ),
				$email
			);
			return null;
		}

		// Refuse to link a user that is already bound to any IdP — if the
		// primary NameID+IdP lookup missed them, this IdP does not own them.
		$existing_name_id = get_user_meta( $candidate->ID, 'oasso_name_id', true );
		if ( ! empty( $existing_name_id ) ) {
			$this->lookup_note = sprintf(
				/* translators: 1: email address, 2: user ID, 3: the IdP slug the account is already linked to. */
				__( 'The asserted email %1$s matched user #%2$d, but that account is already linked to a different SSO identity (Identity Provider "%3$s").', 'open-access-sso' ),
				$email,
				$candidate->ID,
				(string) get_user_meta( $candidate->ID, 'oasso_idp', true )
			);

			Debug_Logger::log(
				'login_denied',
				'Email match refused: user already linked to a different SSO identity',
				array(
					'idp_slug' => $idp_slug,
					'email'    => $email,
				)
			);
			return null;
		}

		// Defence-in-depth: never auto-link an administrator via email.
		// Admins must be linked by explicit admin action (set NameID meta).
		if ( user_can( $candidate, 'manage_options' ) ) {
			$this->lookup_note = sprintf(
				/* translators: 1: email address, 2: user ID. */
				__( 'The asserted email %1$s matched user #%2$d, but that account holds administrator capability — email-linking never adopts an administrator. Link it from the SSO Identity section on its profile.', 'open-access-sso' ),
				$email,
				$candidate->ID
			);

			Debug_Logger::log(
				'login_denied',
				'Email match refused: target user has admin capability',
				array(
					'idp_slug' => $idp_slug,
					'email'    => $email,
				)
			);
			return null;
		}

		return $candidate;
	}

	/**
	 * Create a new WordPress user from SAML data.
	 *
	 * Generates a username from the email prefix and creates the user with
	 * a random password (they will always authenticate via SSO).
	 *
	 * @since 1.0.0
	 *
	 * @param string $name_id    The SAML NameID value.
	 * @param array  $attributes The SAML assertion attributes.
	 * @param string $idp_slug   Slug of the Identity Provider.
	 *
	 * @return \WP_User|null The newly created user, or null on failure.
	 */
	private function create_user_from_saml( string $name_id, array $attributes, string $idp_slug = '' ): ?\WP_User {
		$this->create_error   = '';
		$this->create_context = array();

		// Run the attribute mapper once for both email and username resolution.
		$mapper = new Attribute_Mapper();
		$mapped = $mapper->map( $attributes, $idp_slug );

		// Resolve the email ONLY from the configured attribute mapping (the
		// default SAML email-claim mapping is part of that). The plugin must not
		// guess the email from the NameID or from loose attribute keys — what an
		// SSO user's email is, is the administrator's mapping decision to make,
		// not ours (operator decision 2026-06-20).
		$email = ! empty( $mapped['user_email'] ) && is_email( $mapped['user_email'] )
			? sanitize_email( $mapped['user_email'] )
			: '';

		if ( empty( $email ) || ! is_email( $email ) ) {
			// Record the specific, actionable reason for the caller to write to
			// the DEBUG log. This is a diagnostic detail (the IdP's email
			// attribute is not mapped to user_email), NOT a security event, so it
			// must never go to the audit log.
			$this->create_error = $this->describe_missing_email_failure( $attributes );
			return null;
		}

		// Check if there is a mapped user_login attribute.
		$username = '';

		if ( ! empty( $mapped['user_login'] ) ) {
			$username = sanitize_user( $mapped['user_login'], true );
		}

		// Fall back to generating username from the email prefix.
		if ( empty( $username ) ) {
			$username = sanitize_user( strstr( $email, '@', true ), true );
		}

		if ( empty( $username ) ) {
			$username = sanitize_user( $email, true );
		}

		// Ensure uniqueness.
		$base_username = $username;
		$counter       = 1;

		while ( username_exists( $username ) ) {
			++$counter;
			$username = $base_username . $counter;
		}

		$user_data = array(
			'user_login' => $username,
			'user_email' => $email,
			'user_pass'  => wp_generate_password( 24, true, true ),
		);

		$user_id = wp_insert_user( $user_data );

		if ( is_wp_error( $user_id ) ) {
			// Only recover from a username-collision TOCTOU race (another
			// concurrent SSO login created the row between username_exists()
			// and wp_insert_user()). Any other error — in particular
			// existing_user_email — must NOT fall back to an email lookup,
			// because that would hand the session to the pre-existing account
			// on a first-SSO email collision (C1 takeover vector).
			if ( 'existing_user_login' !== $user_id->get_error_code() ) {
				$this->create_error = $this->describe_insert_failure( $user_id, $email );
				return null;
			}

			$existing = get_user_by( 'email', $email );
			if ( ! $existing instanceof \WP_User ) {
				$this->create_error = sprintf(
					/* translators: %s: the email address asserted by the Identity Provider. */
					__( 'SSO user creation failed: the generated username was taken, but no account holds the asserted email address (%s) to recover with.', 'open-access-sso' ),
					$email
				);
				return null;
			}

			// The race-recovered user must itself be safe to adopt. Refuse if
			// they are already SSO-linked to a different identity, or hold
			// admin capability with no prior linkage to this IdP.
			$existing_name_id = get_user_meta( $existing->ID, 'oasso_name_id', true );
			$existing_idp     = get_user_meta( $existing->ID, 'oasso_idp', true );

			$same_identity = ( $existing_name_id === $name_id ) && ( $existing_idp === $idp_slug );
			if ( ! empty( $existing_name_id ) && ! $same_identity ) {
				$this->create_error = sprintf(
					/* translators: 1: user ID, 2: the IdP slug the account is already linked to. */
					__( 'SSO user creation failed: the generated username was taken by user #%1$d, which is already linked to a different SSO identity (Identity Provider "%2$s").', 'open-access-sso' ),
					$existing->ID,
					(string) $existing_idp
				);
				return null;
			}

			if ( empty( $existing_name_id ) && user_can( $existing, 'manage_options' ) ) {
				$this->create_error = sprintf(
					/* translators: %d: user ID. */
					__( 'SSO user creation failed: the generated username was taken by user #%d, which holds administrator capability and is linked to no SSO identity — an administrator is never adopted automatically. Link it from the SSO Identity section on its profile.', 'open-access-sso' ),
					$existing->ID
				);
				return null;
			}

			return $existing;
		}

		return get_user_by( 'id', $user_id );
	}

	/**
	 * Build an actionable message for the "no email in assertion" provisioning
	 * failure, naming the attributes the IdP actually sent so an operator can
	 * spot an unmapped email attribute and fix the IdP's Attribute Mapping.
	 *
	 * @since 2.1.5
	 *
	 * @param array $attributes The SAML attributes received from the IdP.
	 * @return string
	 */
	private function describe_missing_email_failure( array $attributes ): string {
		$keys = array_keys( $attributes );

		return sprintf(
			/* translators: %s: comma-separated list of SAML attribute names received from the IdP */
			__( 'SSO user creation failed: no email address was found in the SAML assertion. Configure this Identity Provider\'s Attribute Mapping so an email attribute maps to user_email. Attributes received: %s', 'open-access-sso' ),
			empty( $keys ) ? __( '(none)', 'open-access-sso' ) : implode( ', ', $keys )
		);
	}

	/**
	 * Build an actionable message for a wp_insert_user() failure.
	 *
	 * The `existing_user_email` case is the one that hit the operator's live
	 * site: an account already holds the asserted address, so auto-create can
	 * never succeed and the account must be linked instead. Naming the
	 * colliding account and its linkage state is what turns the failure from
	 * "Failed to create or retrieve user account" into something an
	 * administrator can act on without database access.
	 *
	 * Also populates $create_context with the same facts in structured form.
	 *
	 * @since 2.5.0
	 *
	 * @param \WP_Error $error The error wp_insert_user() returned.
	 * @param string    $email The email address that was being provisioned.
	 *
	 * @return string
	 */
	private function describe_insert_failure( \WP_Error $error, string $email ): string {
		$code = $error->get_error_code();

		if ( 'existing_user_email' !== $code ) {
			return sprintf(
				/* translators: 1: WP_Error code from wp_insert_user(), 2: the error message. */
				__( 'SSO user creation failed: wp_insert_user() returned "%1$s" — %2$s', 'open-access-sso' ),
				$code,
				$error->get_error_message()
			);
		}

		$existing = get_user_by( 'email', $email );

		if ( ! $existing instanceof \WP_User ) {
			return sprintf(
				/* translators: %s: the email address asserted by the Identity Provider. */
				__( 'SSO user creation failed: wp_insert_user() returned "existing_user_email" for %s, but no account could be loaded for that address.', 'open-access-sso' ),
				$email
			);
		}

		$linked_idp = (string) get_user_meta( $existing->ID, 'oasso_idp', true );
		$is_admin   = user_can( $existing, 'manage_options' );

		$this->create_context = array(
			'colliding_user_id'    => (int) $existing->ID,
			'colliding_user_login' => (string) $existing->user_login,
			'colliding_is_admin'   => $is_admin,
			'colliding_linked_idp' => $linked_idp,
		);

		$linkage = '' === $linked_idp
			? __( 'is linked to no SSO identity', 'open-access-sso' )
			: sprintf(
				/* translators: %s: IdP slug. */
				__( 'is already linked to the Identity Provider "%s"', 'open-access-sso' ),
				$linked_idp
			);

		$admin_note = $is_admin
			? ' ' . __( 'It holds administrator capability, so email-linking can never adopt it automatically.', 'open-access-sso' )
			: '';

		return sprintf(
			/* translators: 1: email address, 2: user ID, 3: username, 4: linkage description, 5: administrator note (may be empty). */
			__( 'SSO user creation failed: wp_insert_user() returned "existing_user_email" — %1$s already belongs to user #%2$d (%3$s), which %4$s.%5$s Link that account to this SSO identity from the SSO Identity section on its profile.', 'open-access-sso' ),
			$email,
			$existing->ID,
			$existing->user_login,
			$linkage,
			$admin_note
		);
	}

	/**
	 * Compose the full reason an SSO sign-in was denied.
	 *
	 * Answers both halves of the funnel — why no existing user matched, and
	 * why one could not be created — in one debug-log line, because either
	 * half alone leaves an operator guessing.
	 *
	 * @since 2.5.0
	 *
	 * @param string $name_id  The SAML NameID that was asserted.
	 * @param string $idp_slug Slug of the IdP that asserted it.
	 *
	 * @return string
	 */
	private function describe_login_denial( string $name_id, string $idp_slug ): string {
		$parts = array(
			sprintf(
				/* translators: 1: SAML NameID, 2: Identity Provider slug. */
				__( 'SSO sign-in could not create or match an account for NameID %1$s (IdP %2$s).', 'open-access-sso' ),
				$name_id,
				$idp_slug
			),
		);

		if ( '' !== $this->lookup_note ) {
			$parts[] = __( 'Lookup:', 'open-access-sso' ) . ' ' . $this->lookup_note;
		}

		if ( '' !== $this->create_error ) {
			$parts[] = __( 'Creation:', 'open-access-sso' ) . ' ' . $this->create_error;
		}

		return implode( ' ', $parts );
	}

	/**
	 * Extract an email address from SAML NameID and attributes.
	 *
	 * Checks whether the NameID is a valid email; if not, looks for
	 * common email attribute keys in the assertion attributes.
	 *
	 * @since 1.0.0
	 *
	 * @param string $name_id    The SAML NameID value.
	 * @param array  $attributes The SAML assertion attributes.
	 * @param string $idp_slug   Optional IdP slug to check attribute mapping.
	 *
	 * @return string Email address, or empty string if not found.
	 */
	private function extract_email( string $name_id, array $attributes, string $idp_slug = '' ): string {
		// If NameID is a valid email, use it.
		if ( is_email( $name_id ) ) {
			return sanitize_email( $name_id );
		}

		// Check the configured attribute mapping for user_email.
		if ( ! empty( $idp_slug ) ) {
			$mapper = new Attribute_Mapper();
			$mapped = $mapper->map( $attributes, $idp_slug );
			if ( ! empty( $mapped['user_email'] ) && is_email( $mapped['user_email'] ) ) {
				return sanitize_email( $mapped['user_email'] );
			}
		}

		// Fall back to common email attribute keys.
		$email_keys = array(
			'email',
			'Email',
			'emailAddress',
			'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress',
			'http://schemas.xmlsoap.org/claims/EmailAddress',
			'mail',
			'urn:oid:0.9.2342.19200300.100.1.3',
		);

		foreach ( $email_keys as $key ) {
			if ( ! empty( $attributes[ $key ] ) ) {
				$value = is_array( $attributes[ $key ] ) ? $attributes[ $key ][0] : $attributes[ $key ];
				if ( is_email( $value ) ) {
					return sanitize_email( $value );
				}
			}
		}

		return '';
	}

	/**
	 * Determine which configured IdP an ACS response belongs to.
	 *
	 * Resolution order: (1) an explicit `idp` query param preserved in the
	 * RelayState; (2) the response's own Issuer matched to a configured IdP's
	 * entity ID; (3) the first enabled IdP as a last resort.
	 *
	 * Step 2 is essential for multi-IdP installs: the plugin's SP-initiated
	 * RelayState carries only the post-login return URL (no IdP hint), so
	 * relying on the first-enabled fallback alone would verify EVERY response
	 * against the first IdP's certificate — any non-first IdP's response would
	 * then fail "SAML signature verification failed". The response-level Issuer
	 * is present even when the assertion is encrypted, so it is a reliable
	 * selector. The resolved IdP is still independently validated downstream
	 * (the assertion's own Issuer must match this IdP, per validate_issuer()).
	 *
	 * @since 2.1.5
	 *
	 * @param string $relay_state The RelayState value returned with the response.
	 * @param string $saml_b64    The base64-encoded SAML response (POST binding).
	 *
	 * @return string The IdP slug, or '' if none can be determined.
	 */
	private function determine_idp_for_response( string $relay_state, string $saml_b64 ): string {
		// 1. An explicit ?idp= preserved in the RelayState query wins.
		if ( ! empty( $relay_state ) ) {
			$parsed = wp_parse_url( $relay_state );
			if ( ! empty( $parsed['query'] ) ) {
				parse_str( $parsed['query'], $query_params );
				if ( ! empty( $query_params['idp'] ) ) {
					return sanitize_key( $query_params['idp'] );
				}
			}
		}

		// 2. Match the response's own Issuer to a configured IdP.
		$by_issuer = $this->determine_idp_from_issuer( $saml_b64, 'post' );
		if ( '' !== $by_issuer ) {
			return $by_issuer;
		}

		// 3. Last resort: the first enabled IdP (single-IdP installs / unknown issuer).
		$enabled = $this->idp_config->get_enabled();
		if ( ! empty( $enabled ) ) {
			return array_key_first( $enabled );
		}

		return '';
	}

	/**
	 * Render an auto-submitting POST binding form.
	 *
	 * Used when the IdP's SSO binding is configured as HTTP-POST.
	 * Outputs a minimal HTML page with a form that auto-submits via JavaScript.
	 *
	 * @since 1.0.0
	 *
	 * @param string $destination  The IdP SSO URL.
	 * @param string $saml_request The base64-encoded SAML AuthnRequest.
	 * @param string $relay_state  The relay state URL.
	 *
	 * @return void Outputs HTML directly.
	 */
	private function render_post_binding_form( string $destination, string $saml_request, string $relay_state ): void {
		?>
		<!DOCTYPE html>
		<html>
		<head>
			<meta charset="utf-8">
			<title><?php esc_html_e( 'Redirecting to Identity Provider...', 'open-access-sso' ); ?></title>
		</head>
		<body onload="document.getElementById('oasso-post-form').submit();">
			<noscript>
				<p><?php esc_html_e( 'JavaScript is disabled. Click the button below to continue.', 'open-access-sso' ); ?></p>
			</noscript>
			<form id="oasso-post-form" method="post" action="<?php echo esc_url( $destination ); ?>">
				<input type="hidden" name="SAMLRequest" value="<?php echo esc_attr( $saml_request ); ?>" />
				<input type="hidden" name="RelayState" value="<?php echo esc_attr( $relay_state ); ?>" />
				<noscript>
					<input type="submit" value="<?php esc_attr_e( 'Continue', 'open-access-sso' ); ?>" />
				</noscript>
			</form>
		</body>
		</html>
		<?php
	}

	/**
	 * Get the current request URL.
	 *
	 * @since 1.0.0
	 *
	 * @return string The current full URL.
	 */
	private function get_current_url(): string {
		$scheme = is_ssl() ? 'https' : 'http';
		$host   = isset( $_SERVER['HTTP_HOST'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_HOST'] ) ) : '';
		$uri    = isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '/';

		return $scheme . '://' . $host . $uri;
	}

	/**
	 * Redirect to a safe URL after logout, appending a `loggedout` flag.
	 *
	 * @since 1.0.0
	 *
	 * @param string $target_url Optional target URL. Falls back to home_url().
	 *
	 * @return void
	 */
	private function redirect_after_logout( string $target_url = '' ): void {
		$target_url = $this->sanitize_logout_return_url( $target_url );

		wp_safe_redirect( add_query_arg( 'loggedout', 'true', $target_url ) );
	}

	/**
	 * Determine where the browser should return after logout.
	 *
	 * @since 1.0.0
	 *
	 * @return string Same-site URL to return to after logout.
	 */
	private function get_logout_return_url(): string {
		$referer = wp_get_referer();

		return $this->sanitize_logout_return_url( is_string( $referer ) ? $referer : '' );
	}

	/**
	 * Sanitize a post-logout return URL to same-site destinations only.
	 *
	 * @since 1.0.0
	 *
	 * @param string $target_url Candidate return URL.
	 *
	 * @return string Safe same-site URL.
	 */
	private function sanitize_logout_return_url( string $target_url ): string {
		if ( empty( $target_url ) ) {
			return home_url( '/' );
		}

		$target_host = wp_parse_url( $target_url, PHP_URL_HOST );
		$site_host   = wp_parse_url( home_url( '/' ), PHP_URL_HOST );

		if ( ! empty( $target_host ) && ! empty( $site_host ) && strtolower( $target_host ) === strtolower( $site_host ) ) {
			return $target_url;
		}

		return home_url( '/' );
	}
}
