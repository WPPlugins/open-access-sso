<?php
/**
 * Main plugin orchestrator.
 *
 * Implements the singleton pattern and is responsible for loading all
 * feature modules that make up the Open Access SSO plugin.
 *
 * @package OpenAccessSSO
 * @since   1.0.0
 */

namespace OpenAccessSSO; // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedNamespaceFound -- OpenAccessSSO is the plugin's unique namespace (a valid prefix per the WP plugin guidelines).

// Prevent direct access.
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

require_once OASSO_PLUGIN_DIR . 'includes/class-cert-checker.php';
require_once OASSO_PLUGIN_DIR . 'includes/class-block-visibility.php';
require_once OASSO_PLUGIN_DIR . 'includes/class-media-restriction.php';
require_once OASSO_PLUGIN_DIR . 'includes/class-media-relocator.php';
require_once OASSO_PLUGIN_DIR . 'includes/interface-protocol-engine.php';
require_once OASSO_PLUGIN_DIR . 'includes/class-protocol-registry.php';

/**
 * Class Plugin
 *
 * Central orchestrator — boots the plugin and manages module lifecycle.
 *
 * @since 1.0.0
 */
class Plugin {

	/**
	 * Singleton instance.
	 *
	 * @since 1.0.0
	 * @var Plugin|null
	 */
	private static $instance = null;

	/**
	 * Loaded module instances keyed by slug.
	 *
	 * @since 1.0.0
	 * @var array<string, object>
	 */
	private $modules = array();

	/**
	 * Return the singleton instance, creating it on first call.
	 *
	 * Hooked to `plugins_loaded` in the main plugin file.
	 *
	 * @since 1.0.0
	 *
	 * @return Plugin
	 */
	public static function instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	/**
	 * Constructor — private to enforce singleton pattern.
	 *
	 * @since 1.0.0
	 */
	private function __construct() {
		$this->init();
	}

	/**
	 * Initialise the plugin.
	 *
	 * Called once from the constructor. Loads all enabled modules and
	 * fires the `oasso_loaded` action so third-party code can hook in.
	 *
	 * @since 1.0.0
	 *
	 * @return void
	 */
	private function init() {
		// H5: transparently encrypt/decrypt sensitive keys in oasso_settings.
		// Registered before anything that reads settings so every caller
		// — oasso_get_setting, direct get_option, export routines — sees
		// plaintext while storage holds ciphertext.
		add_filter( 'option_oasso_settings', array( $this, 'filter_decrypt_settings' ) );
		add_filter( 'pre_update_option_oasso_settings', array( $this, 'filter_encrypt_settings' ), 10, 1 );
		add_action( 'admin_notices', array( $this, 'render_decrypt_failure_notice' ) );

		// Register cron handler for replay cache cleanup.
		add_action( 'oasso_cleanup_replay_cache', array( $this, 'cleanup_replay_cache' ) );
		add_action( 'oasso_cert_check', array( Cert_Checker::class, 'cron_check_all' ) );
		add_action( 'oasso_cert_grace_check', array( Cert_Checker::class, 'process_grace_periods' ) );

		// Run upgrade routines if plugin version has changed (admin only to avoid
		// loading wp-admin/includes/upgrade.php on front-end requests).
		if ( is_admin() ) {
			$stored_version = get_option( 'oasso_db_version', '0' );
			if ( version_compare( $stored_version, OASSO_VERSION, '<' ) ) {
				Audit_Log::create_table();
				// Both idempotent. Not version-gated: an update never runs
				// activate(), so this is the only place a lost schedule or a
				// missing replay table gets repaired.
				Replay_Store::create_table();
				self::ensure_cron_scheduled();

				// 2.3.0: seed the independent cert-pin anchors (A2, CWE-295).
				if ( version_compare( $stored_version, '2.3.0', '<' ) ) {
					IdP_Config::migrate_pin_anchors();
				}

				// 2.4.0: A3 media relocation (CWE-284) — provision the private
				// root, refresh the protected dir's .htaccess to dual syntax,
				// and flush rewrite rules for the size-aware gateway route.
				// NEVER moves files: migration is the admin's button (spec §8).
				// Guarded: a Throwable here (host-disabled FS function on
				// PHP 8) would otherwise WSOD EVERY admin request until the
				// version option updates — an upgrade must never brick
				// wp-admin. Provisioning re-runs on demand (module save,
				// first relocate), so skipping is safe degradation.
				if ( version_compare( $stored_version, '2.4.0', '<' )
					&& oasso_is_module_enabled( 'media_restriction' ) ) {
					try {
						Media_Relocator::ensure_private_root();
						Media_Restriction::create_protected_directory();
					} catch ( \Throwable $e ) {
						Debug_Logger::log(
							'media_exception',
							sprintf(
								'2.4.0 upgrade provisioning caught %1$s: %2$s at %3$s:%4$d',
								get_class( $e ),
								$e->getMessage(),
								$e->getFile(),
								$e->getLine()
							),
							array( 'code' => 'oasso_upgrade_exception' )
						);
					}
					set_transient( 'oasso_media_flush_needed', true, HOUR_IN_SECONDS );
					delete_transient( 'oasso_media_counts' );
				}

				// 3.1.0: the force-SSO break-glass key becomes a one-way
				// verifier. Cleartext at rest is the defect being fixed, so
				// this is not gated behind an admin action.
				if ( version_compare( $stored_version, '3.1.0', '<' ) ) {
					self::migrate_bypass_key();
				}

				update_option( 'oasso_db_version', OASSO_VERSION );
			}
		}

		$this->load_modules();

		/**
		 * Fires after all Open Access SSO modules have been loaded.
		 *
		 * @since 1.0.0
		 *
		 * @param Plugin $plugin The plugin singleton instance.
		 */
		do_action( 'oasso_loaded', $this );
	}

	/**
	 * Register the protocol engines this site actually needs.
	 *
	 * SAML always registers. OIDC registers only when at least one
	 * configured IdP declares it — so a pure-SAML site gains no OIDC
	 * callback route and no new front-end surface at all, and there is no
	 * module toggle an administrator could forget to flip.
	 *
	 * Deliberately NOT gated on `enabled`: an OP an administrator is still
	 * setting up must remain testable (the admin "Test Connection" flow
	 * needs the engine registered), and a disabled IdP is already refused
	 * at login regardless of whether its engine is registered.
	 *
	 * Public and static so it is independently testable — Plugin's
	 * constructor is private, and tests need to call this without booting
	 * the whole singleton.
	 *
	 * @since 3.0.0
	 *
	 * @return void
	 */
	public static function register_protocol_engines(): void {
		Protocol_Registry::register( new SAML_SP() );

		foreach ( oasso_get_idp_list() as $slug ) {
			$config = oasso_get_idp_config( $slug );

			if ( is_array( $config ) && 'oidc' === ( $config['protocol'] ?? 'saml' ) ) {
				Protocol_Registry::register( new OIDC_RP() );
				return; // One OIDC IdP is enough to justify registering the engine.
			}
		}
	}

	/**
	 * Load feature modules.
	 *
	 * Each module is instantiated only when its corresponding class file
	 * exists and (where applicable) the module is enabled in settings.
	 * Add new modules here as the plugin grows.
	 *
	 * @since 1.0.0
	 * @since 3.0.0 Registers protocol engines with Protocol_Registry before
	 *              Login_Handler, which now dispatches callbacks through it.
	 *
	 * @return void
	 */
	private function load_modules() {
		// Register protocol engines before Login_Handler, which dispatches
		// through the registry.
		self::register_protocol_engines();

		// Core: Login Handler — always loaded.
		$this->register_module( new Login_Handler() );

		// Admin — only in admin context.
		$this->register_module( new Admin() );

		// Attribute Mapper — always loaded (part of core).
		$this->register_module( new Attribute_Mapper() );

		// Account Linker — always loaded (part of core). Owns the SSO-identity
		// linkage for existing users and the unmatched-attempt candidate store.
		$this->register_module( new Account_Linker() );

		// Role Mapper — resolves WP roles from SAML attribute values.
		if ( oasso_is_module_enabled( 'role_mapping' ) ) {
			$this->register_module( new Role_Mapper() );
		}

		// Page Restrictor — restrict content by role or SSO status.
		if ( oasso_is_module_enabled( 'page_restriction' ) ) {
			$this->register_module( new Page_Restrictor() );
		}

		// WooCommerce Bridge — map SAML attributes to WC customer fields.
		if ( oasso_is_module_enabled( 'woocommerce' ) ) {
			$this->register_module( new Woo_Bridge() );
		}

		// Shortcodes — [oasso_restrict] and [oasso_login_button].
		$this->register_module( new Shortcodes() );

		// Audit Log — database-backed SSO event logging.
		if ( oasso_is_module_enabled( 'audit_log' ) ) {
			$this->register_module( new Audit_Log() );
		}

		// Redirect Rules — always loaded (part of core).
		$this->register_module( new Redirect_Rules() );

		// Block Visibility — show/hide Gutenberg blocks by role or SSO status.
		if ( oasso_is_module_enabled( 'block_visibility' ) ) {
			$this->register_module( new Block_Visibility() );
		}

		// Media / File Restriction — proxy file delivery with role/SSO checks.
		if ( oasso_is_module_enabled( 'media_restriction' ) ) {
			$this->register_module( new Media_Restriction() );
		}
	}

	/**
	 * Register and initialise a module if it is available.
	 *
	 * @since 1.0.0
	 *
	 * @param Module_Interface $module The module instance.
	 *
	 * @return void
	 */
	private function register_module( Module_Interface $module ): void {
		if ( $module->is_available() ) {
			$module->init();
			$this->modules[ $module->get_slug() ] = $module;
		}
	}

	/**
	 * Retrieve a loaded module by its slug.
	 *
	 * @since 1.0.0
	 *
	 * @param string $slug Module slug (e.g. 'role_mapper', 'admin').
	 *
	 * @return object|null The module instance, or null if not loaded.
	 */
	public function get_module( string $slug ) {
		return $this->modules[ $slug ] ?? null;
	}

	/**
	 * Make sure the plugin's cron events exist. Idempotent and free.
	 *
	 * Called from activate() and from the upgrade block: WordPress does not
	 * run the activation hook on an update, so a schedule lost to a cleared
	 * cron table used to stay lost, and the replay table then grew forever.
	 *
	 * @since 3.1.1
	 *
	 * @return void
	 */
	public static function ensure_cron_scheduled(): void {
		foreach ( array( 'oasso_cleanup_replay_cache', 'oasso_cert_check', 'oasso_cert_grace_check' ) as $hook ) {
			if ( ! wp_next_scheduled( $hook ) ) {
				wp_schedule_event( time(), 'daily', $hook );
			}
		}
	}

	/**
	 * Plugin activation callback.
	 *
	 * Sets sensible default settings on first activation. Existing settings
	 * are preserved so data is never lost on reactivation.
	 *
	 * @since 1.0.0
	 *
	 * @return void
	 */
	public static function activate() {
		$existing = get_option( 'oasso_settings' );

		if ( false === $existing ) {
			$defaults = array(
				'clock_skew'      => 120,
				'force_sso'       => false,
				'bypass_urls'     => array(),
				'enabled_modules' => array(
					'core',
					'attribute_mapping',
					'role_mapping',
				),
			);

			add_option( 'oasso_settings', $defaults );
		}

		self::ensure_cron_scheduled();

		// Create the audit log table.
		Audit_Log::create_table();

		// Create the replay protection table.
		Replay_Store::create_table();

		// Create the protected media directory if the media_restriction module is enabled.
		$settings = get_option( 'oasso_settings', array() );
		$enabled  = $settings['enabled_modules'] ?? array();
		if ( in_array( 'media_restriction', $enabled, true ) ) {
			Media_Restriction::create_protected_directory();
		}
	}

	/**
	 * Plugin deactivation callback.
	 *
	 * Intentionally does NOT delete options or user data so that settings
	 * survive a deactivate/reactivate cycle. Full cleanup happens only
	 * via uninstall.php.
	 *
	 * @since 1.0.0
	 *
	 * @return void
	 */
	/**
	 * Clean up expired SAML request transients used for replay protection.
	 *
	 * WordPress handles transient expiry lazily, but this cron job ensures
	 * stale entries don't accumulate in the options table.
	 *
	 * @since 1.0.0
	 *
	 * @return void
	 */
	public function cleanup_replay_cache(): void {
		// Clean up the atomic replay store table.
		Replay_Store::cleanup();

		// Also clean up legacy transients for backward compatibility.
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$wpdb->query(
			$wpdb->prepare(
				"DELETE a, b FROM {$wpdb->options} a
				LEFT JOIN {$wpdb->options} b ON b.option_name = CONCAT('_transient_timeout_', SUBSTRING(a.option_name, 12))
				WHERE a.option_name LIKE %s
				AND b.option_value < %d",
				'_transient_oasso_req_%',
				time()
			)
		);
	}

	/**
	 * 3.1.0 migration: replace a cleartext bypass key with a one-way verifier.
	 *
	 * Idempotent by the storage tag, which matters because the enclosing
	 * upgrade block re-runs on every version bump — re-hashing an already
	 * tagged value would change the stored string and so invalidate every
	 * issued bypass cookie for nothing.
	 *
	 * Runs unconditionally at upgrade rather than behind an admin action (the
	 * pattern A2/2.3.0 and A3/2.4.0 used). Those rewrote IdP configs and moved
	 * files, so gating them bought real safety; this rewrites a single scalar,
	 * and leaving that scalar in cleartext is the defect the release exists to
	 * fix. Gating would preserve it for exactly as long as nobody logged in.
	 *
	 * Note the caller sits inside is_admin(), so this lands on the first
	 * wp-admin request after the files change, not at file-replacement time.
	 * oasso_verify_bypass_key()'s legacy branch covers that window.
	 *
	 * @since 3.1.0
	 *
	 * @return void
	 */
	public static function migrate_bypass_key(): void {
		$settings = get_option( 'oasso_settings', array() );

		if ( ! is_array( $settings ) || ! array_key_exists( 'bypass_secret_key', $settings ) ) {
			return;
		}

		$stored = (string) $settings['bypass_secret_key'];

		if ( '' === $stored || oasso_bypass_key_is_hashed( $stored ) ) {
			return;
		}

		$settings['bypass_secret_key'] = oasso_hash_bypass_key( $stored );
		update_option( 'oasso_settings', $settings );
	}

	/**
	 * Plugin deactivation handler.
	 *
	 * @since 1.0.0
	 *
	 * @return void
	 */
	public static function deactivate() {
		// Unschedule the replay cache cleanup cron.
		$timestamp = wp_next_scheduled( 'oasso_cleanup_replay_cache' );
		if ( $timestamp ) {
			wp_unschedule_event( $timestamp, 'oasso_cleanup_replay_cache' );
		}

		// Unschedule the audit log cleanup cron.
		$audit_timestamp = wp_next_scheduled( 'oasso_audit_cleanup' );
		if ( $audit_timestamp ) {
			wp_unschedule_event( $audit_timestamp, 'oasso_audit_cleanup' );
		}

		wp_clear_scheduled_hook( 'oasso_cert_check' );
		wp_clear_scheduled_hook( 'oasso_cert_grace_check' );
	}

	/**
	 * Keys in oasso_settings whose values are sensitive and must be
	 * encrypted at rest. The IdP's public certificate is NOT here — it's
	 * public material shipped in IdP metadata XML, and encrypting it
	 * would only obscure diagnostics without meaningful gain.
	 *
	 * @since 1.4.9
	 */
	private const ENCRYPTED_SETTING_KEYS = array(
		'sp_private_key',
		'sp_encryption_private_key',
	);

	/**
	 * Decrypt sensitive keys when oasso_settings is read.
	 *
	 * @since 1.4.9
	 *
	 * @param mixed $value Raw option value from the database.
	 * @return mixed
	 */
	public function filter_decrypt_settings( $value ) {
		if ( ! is_array( $value ) ) {
			return $value;
		}

		foreach ( self::ENCRYPTED_SETTING_KEYS as $key ) {
			if ( ! isset( $value[ $key ] ) || ! is_string( $value[ $key ] ) ) {
				continue;
			}

			if ( ! Crypto::is_encrypted( $value[ $key ] ) ) {
				continue;
			}

			$plain = Crypto::decrypt( $value[ $key ] );
			if ( null === $plain ) {
				// Failed MAC — likely AUTH_KEY was rotated. Flag for admin
				// notice and surface the field as empty so downstream code
				// (signing, decryption) fails loudly rather than silently.
				set_transient( 'oasso_decrypt_failed_' . $key, 1, HOUR_IN_SECONDS );
				$value[ $key ] = '';
				continue;
			}

			$value[ $key ] = $plain;
		}

		return $value;
	}

	/**
	 * Encrypt sensitive keys before oasso_settings is written.
	 *
	 * @since 1.4.9
	 *
	 * @param mixed $value Array about to be saved.
	 * @return mixed
	 */
	public function filter_encrypt_settings( $value ) {
		if ( ! is_array( $value ) ) {
			return $value;
		}

		foreach ( self::ENCRYPTED_SETTING_KEYS as $key ) {
			if ( ! isset( $value[ $key ] ) || ! is_string( $value[ $key ] ) ) {
				continue;
			}

			if ( '' === $value[ $key ] ) {
				continue;
			}

			$value[ $key ] = Crypto::encrypt( $value[ $key ] );
		}

		return $value;
	}

	/**
	 * Render an admin notice if any encrypted setting failed to decrypt.
	 *
	 * Typical cause: admin rotated WordPress salts. Without this notice the
	 * failure would manifest as silent SAML signature/decryption failures.
	 *
	 * @since 1.4.9
	 * @since 3.0.0 Also checks the per-IdP OIDC client_secret decrypt-failure
	 *              transient set by IdP_Config::decrypt_secrets(). That key
	 *              is not in ENCRYPTED_SETTING_KEYS — it isn't a
	 *              oasso_settings field, it's a per-slug IdP option — so it
	 *              needs its own loop rather than folding into the one
	 *              above. On a managed host with no DB or server-log access
	 *              this notice is the only diagnostic surface, so a silent
	 *              miss here means a silently broken OIDC login.
	 *
	 * @return void
	 */
	public function render_decrypt_failure_notice(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}

		foreach ( self::ENCRYPTED_SETTING_KEYS as $key ) {
			if ( ! get_transient( 'oasso_decrypt_failed_' . $key ) ) {
				continue;
			}

			echo '<div class="notice notice-error"><p>';
			echo esc_html(
				sprintf(
					/* translators: %s: settings key name */
					__( 'Open Access SSO could not decrypt the stored value of "%s". Your WordPress AUTH_KEY may have been rotated. Re-enter this value on the Service Provider settings page to recover.', 'open-access-sso' ),
					$key
				)
			);
			echo '</p></div>';
		}

		// Per-IdP OIDC client_secret failures. Named per slug (never the
		// secret or ciphertext itself — a slug isn't sensitive) so an admin
		// running several IdPs knows exactly which one needs re-entry.
		foreach ( oasso_get_idp_list() as $idp_slug ) {
			if ( ! get_transient( 'oasso_decrypt_failed_client_secret_' . $idp_slug ) ) {
				continue;
			}

			echo '<div class="notice notice-error"><p>';
			echo esc_html(
				sprintf(
					/* translators: %s: IdP slug */
					__( 'Open Access SSO could not decrypt the stored client secret for the identity provider "%s". Your WordPress AUTH_KEY may have been rotated. Re-enter the client secret on that provider\'s settings page to recover.', 'open-access-sso' ),
					$idp_slug
				)
			);
			echo '</p></div>';
		}
	}
}
