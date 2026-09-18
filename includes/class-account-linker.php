<?php
/**
 * Account Linker — links existing WordPress users to SSO identities.
 *
 * The plugin identifies a returning SSO user by the `oasso_name_id` +
 * `oasso_idp` user-meta pair. Users who predate SSO (or who were created by
 * hand) carry neither, so they fall through the provisioning funnel and are
 * denied. Email-linking is opt-in and, by design, never adopts an
 * administrator — which leaves administrators with no supported linking path
 * at all. This module is that path.
 *
 * It also keeps a bounded record of sign-in attempts that matched no user, so
 * an administrator can pick the identity to link instead of transcribing an
 * opaque NameID by hand.
 *
 * @package OpenAccessSSO
 * @since   2.5.0
 */

namespace OpenAccessSSO; // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedNamespaceFound -- OpenAccessSSO is the plugin's unique namespace (a valid prefix per the WP plugin guidelines).

// Prevent direct access.
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Class Account_Linker
 *
 * @since 2.5.0
 */
class Account_Linker implements Module_Interface {

	/**
	 * Option holding captured unmatched sign-in attempts.
	 *
	 * Stored with autoload=false: it is only read on the profile screen.
	 *
	 * @since 2.5.0
	 * @var string
	 */
	const CANDIDATE_OPTION = 'oasso_link_candidates';

	/**
	 * Hard cap on stored candidates. Oldest `last_seen` is evicted first.
	 *
	 * @since 2.5.0
	 * @var int
	 */
	const MAX_CANDIDATES = 50;

	/**
	 * Candidate lifetime in seconds (7 days).
	 *
	 * A literal rather than `7 * DAY_IN_SECONDS` so the store carries no
	 * dependency on a WordPress constant — it is exercised by hermetic unit
	 * tests that do not load WP.
	 *
	 * @since 2.5.0
	 * @var int
	 */
	const CANDIDATE_TTL = 604800;

	/**
	 * Cap on the attribute names recorded per candidate, bounding option size
	 * against an IdP that asserts an unusually wide attribute set.
	 *
	 * @since 2.5.0
	 * @var int
	 */
	const MAX_ATTR_KEYS = 50;

	/**
	 * Initialise the module.
	 *
	 * @since 2.5.0
	 *
	 * @return void
	 */
	public function init(): void {
		// show_user_profile fires on a user's OWN profile, edit_user_profile on
		// someone else's. The render itself is capability-gated — see
		// render_profile_section().
		add_action( 'show_user_profile', array( $this, 'render_profile_section' ) );
		add_action( 'edit_user_profile', array( $this, 'render_profile_section' ) );

		add_action( 'personal_options_update', array( $this, 'handle_profile_save' ) );
		add_action( 'edit_user_profile_update', array( $this, 'handle_profile_save' ) );

		add_action( 'admin_notices', array( $this, 'render_link_notice' ) );
	}

	/**
	 * This module has no environmental prerequisites — linking is core
	 * behaviour, not a toggleable feature.
	 *
	 * @since 2.5.0
	 *
	 * @return bool
	 */
	public function is_available(): bool {
		return true;
	}

	/**
	 * Return the module slug.
	 *
	 * @since 2.5.0
	 *
	 * @return string
	 */
	public function get_slug(): string {
		return 'account_linker';
	}

	/*
	|----------------------------------------------------------------------
	| Candidate Store
	|----------------------------------------------------------------------
	*/

	/**
	 * Record an SSO sign-in attempt that matched no WordPress user.
	 *
	 * Called only from the two terminal denial branches in
	 * `Login_Handler::process_saml_login()`, both of which sit downstream of
	 * signature validation — so only identities a configured IdP actually
	 * asserted can enter the store.
	 *
	 * @since 2.5.0
	 *
	 * @param string $name_id   The SAML NameID that was asserted.
	 * @param string $idp_slug  Slug of the IdP that asserted it.
	 * @param string $email     Mapped email address, if one resolved.
	 * @param array  $attr_keys Names of the attributes the IdP sent.
	 *
	 * @return void
	 */
	public static function record( string $name_id, string $idp_slug, string $email = '', array $attr_keys = array() ): void {
		$name_id  = sanitize_text_field( $name_id );
		$idp_slug = oasso_sanitize_slug( $idp_slug );

		if ( '' === $name_id || '' === $idp_slug ) {
			return;
		}

		$email     = '' === $email ? '' : sanitize_email( $email );
		$attr_keys = array_slice( array_map( 'sanitize_text_field', array_values( $attr_keys ) ), 0, self::MAX_ATTR_KEYS );

		$now        = time();
		$candidates = self::prune( self::read() );
		$key        = self::key( $name_id, $idp_slug );

		if ( isset( $candidates[ $key ] ) ) {
			$candidates[ $key ]['last_seen'] = $now;
			$candidates[ $key ]['count']     = (int) $candidates[ $key ]['count'] + 1;

			// A later attempt may carry detail the first one lacked (e.g. the
			// admin fixed the attribute mapping between tries).
			if ( '' !== $email ) {
				$candidates[ $key ]['email'] = $email;
			}
			if ( ! empty( $attr_keys ) ) {
				$candidates[ $key ]['attr_keys'] = $attr_keys;
			}
		} else {
			$candidates[ $key ] = array(
				'name_id'    => $name_id,
				'idp_slug'   => $idp_slug,
				'email'      => $email,
				'attr_keys'  => $attr_keys,
				'first_seen' => $now,
				'last_seen'  => $now,
				'count'      => 1,
			);
		}

		if ( count( $candidates ) > self::MAX_CANDIDATES ) {
			$candidates = self::sort_newest_first( $candidates );
			$candidates = array_slice( $candidates, 0, self::MAX_CANDIDATES, true );
		}

		update_option( self::CANDIDATE_OPTION, $candidates, false );
	}

	/**
	 * All live candidates, newest attempt first.
	 *
	 * Expired rows are filtered out of the returned set; they are physically
	 * removed on the next write, so reading the profile screen costs no
	 * database write.
	 *
	 * @since 2.5.0
	 *
	 * @return array List of candidate arrays.
	 */
	public static function all(): array {
		return array_values( self::sort_newest_first( self::prune( self::read() ) ) );
	}

	/**
	 * Drop one identity from the store.
	 *
	 * Called after a successful link — the candidate has served its purpose,
	 * and keeping identity data past its usefulness is exactly what the TTL
	 * exists to prevent.
	 *
	 * @since 2.5.0
	 *
	 * @param string $name_id  The SAML NameID.
	 * @param string $idp_slug Slug of the IdP.
	 *
	 * @return void
	 */
	public static function forget( string $name_id, string $idp_slug ): void {
		$name_id  = sanitize_text_field( $name_id );
		$idp_slug = oasso_sanitize_slug( $idp_slug );

		$candidates = self::prune( self::read() );
		unset( $candidates[ self::key( $name_id, $idp_slug ) ] );

		update_option( self::CANDIDATE_OPTION, $candidates, false );
	}

	/**
	 * Empty the store.
	 *
	 * @since 2.5.0
	 *
	 * @return void
	 */
	public static function clear(): void {
		update_option( self::CANDIDATE_OPTION, array(), false );
	}

	/*
	|----------------------------------------------------------------------
	| Store Internals
	|----------------------------------------------------------------------
	*/

	/**
	 * Read the raw stored map, tolerating a corrupt option.
	 *
	 * @since 2.5.0
	 *
	 * @return array
	 */
	private static function read(): array {
		$stored = get_option( self::CANDIDATE_OPTION, array() );

		return is_array( $stored ) ? $stored : array();
	}

	/**
	 * Map key for an identity.
	 *
	 * A hash purely to keep arbitrary NameID bytes out of array keys — this
	 * is a lookup key, not a security control.
	 *
	 * @since 2.5.0
	 *
	 * @param string $name_id  The SAML NameID.
	 * @param string $idp_slug Slug of the IdP.
	 *
	 * @return string
	 */
	private static function key( string $name_id, string $idp_slug ): string {
		return md5( $idp_slug . "\0" . $name_id );
	}

	/**
	 * Drop expired and malformed rows.
	 *
	 * @since 2.5.0
	 *
	 * @param array $candidates Raw stored map.
	 *
	 * @return array
	 */
	private static function prune( array $candidates ): array {
		$cutoff = time() - self::CANDIDATE_TTL;
		$live   = array();

		foreach ( $candidates as $key => $entry ) {
			if ( ! is_array( $entry ) || empty( $entry['name_id'] ) || empty( $entry['idp_slug'] ) ) {
				continue;
			}
			if ( (int) ( $entry['last_seen'] ?? 0 ) < $cutoff ) {
				continue;
			}
			$live[ $key ] = $entry;
		}

		return $live;
	}

	/**
	 * Sort a candidate map by most recent attempt, preserving keys.
	 *
	 * @since 2.5.0
	 *
	 * @param array $candidates Candidate map.
	 *
	 * @return array
	 */
	private static function sort_newest_first( array $candidates ): array {
		uasort(
			$candidates,
			static function ( $a, $b ) {
				return (int) $b['last_seen'] <=> (int) $a['last_seen'];
			}
		);

		return $candidates;
	}

	/*
	|----------------------------------------------------------------------
	| Link API
	|----------------------------------------------------------------------
	*/

	/**
	 * Bind a WordPress user to an SSO identity.
	 *
	 * When another user already holds this exact (NameID, IdP) pair the
	 * identity is MOVED in this one call: the previous holder is released
	 * before the target is written, so the pair never has two holders —
	 * `Login_Handler::find_existing_user()` queries it with `number => 1`
	 * and would otherwise resolve an arbitrary one.
	 *
	 * The `oasso-link-identity` nonce is verified by the caller
	 * (`handle_profile_save()`), which is where the request context lives.
	 *
	 * @since 2.5.0
	 *
	 * @param int    $user_id  The WordPress user to link.
	 * @param string $name_id  The SAML NameID asserted for this person.
	 * @param string $idp_slug Slug of the Identity Provider that asserts it.
	 *
	 * @return true|\WP_Error True on success, WP_Error describing the refusal.
	 */
	public static function link( int $user_id, string $name_id, string $idp_slug ) {
		if ( ! current_user_can( 'manage_options' ) || ! current_user_can( 'edit_user', $user_id ) ) {
			return new \WP_Error(
				'oasso_link_denied',
				__( 'You do not have permission to change SSO identity linkage.', 'open-access-sso' )
			);
		}

		$user = get_user_by( 'id', $user_id );
		if ( ! $user instanceof \WP_User ) {
			return new \WP_Error(
				'oasso_link_no_user',
				__( 'That WordPress user does not exist.', 'open-access-sso' )
			);
		}

		$name_id  = sanitize_text_field( $name_id );
		$idp_slug = oasso_sanitize_slug( $idp_slug );

		if ( '' === $name_id ) {
			return new \WP_Error(
				'oasso_link_empty_name_id',
				__( 'Enter the NameID the Identity Provider asserts for this person.', 'open-access-sso' )
			);
		}

		$idp_config = oasso_get_idp_config( $idp_slug );
		if ( empty( $idp_config ) || ! is_array( $idp_config ) ) {
			return new \WP_Error(
				'oasso_link_unknown_idp',
				__( 'That Identity Provider is not configured.', 'open-access-sso' )
			);
		}

		// Displace every other holder FIRST — see the uniqueness note above.
		$previous = null;

		foreach ( self::find_holders( $name_id, $idp_slug ) as $holder ) {
			if ( $holder->ID === $user_id ) {
				continue;
			}
			$previous = $holder; // Named in the identity_linked message below.

			delete_user_meta( $holder->ID, 'oasso_name_id' );
			delete_user_meta( $holder->ID, 'oasso_idp' );

			Audit_Log::log(
				'identity_unlinked',
				sprintf(
					/* translators: 1: NameID, 2: IdP slug, 3: previous username, 4: new username */
					__( 'SSO identity %1$s (%2$s) moved off %3$s and onto %4$s by an administrator.', 'open-access-sso' ),
					$name_id,
					$idp_slug,
					$holder->user_login,
					$user->user_login
				),
				array(
					'user_id'       => $holder->ID,
					'username'      => $holder->user_login,
					'idp_slug'      => $idp_slug,
					'name_id'       => $name_id,
					'moved_to_id'   => $user_id,
					'moved_to_user' => $user->user_login,
				)
			);

			do_action( 'oasso_identity_unlinked', $holder->ID, $name_id, $idp_slug, $idp_config );
		}

		// The target's OWN prior identity, if different, is released too —
		// and announced, exactly as a displacement is. Until 3.1.1 this write
		// silently overwrote it, so oasso_identity_unlinked listeners and the
		// audit log both missed a real unlink.
		$old_name_id = (string) get_user_meta( $user_id, 'oasso_name_id', true );
		$old_idp     = (string) get_user_meta( $user_id, 'oasso_idp', true );

		if ( '' !== $old_name_id && ( $old_name_id !== $name_id || $old_idp !== $idp_slug ) ) {
			$old_idp_config = oasso_get_idp_config( $old_idp );

			Audit_Log::log(
				'identity_unlinked',
				sprintf(
					/* translators: 1: old NameID, 2: old IdP slug, 3: username, 4: new NameID, 5: new IdP slug */
					__( 'SSO identity %1$s (%2$s) released from %3$s, replaced by %4$s (%5$s) by an administrator.', 'open-access-sso' ),
					$old_name_id,
					$old_idp,
					$user->user_login,
					$name_id,
					$idp_slug
				),
				array(
					'user_id'     => $user_id,
					'username'    => $user->user_login,
					'idp_slug'    => $old_idp,
					'name_id'     => $old_name_id,
					'replaced_by' => $name_id,
					'replaced_on' => $idp_slug,
				)
			);

			do_action( 'oasso_identity_unlinked', $user_id, $old_name_id, $old_idp, is_array( $old_idp_config ) ? $old_idp_config : array() );
		}

		update_user_meta( $user_id, 'oasso_name_id', $name_id );
		update_user_meta( $user_id, 'oasso_idp', $idp_slug );

		// The candidate has served its purpose.
		self::forget( $name_id, $idp_slug );

		Audit_Log::log(
			'identity_linked',
			$previous instanceof \WP_User && $previous->ID !== $user_id
				? sprintf(
					/* translators: 1: NameID, 2: IdP slug, 3: username, 4: previous username */
					__( 'SSO identity %1$s (%2$s) linked to %3$s by an administrator, moved from %4$s.', 'open-access-sso' ),
					$name_id,
					$idp_slug,
					$user->user_login,
					$previous->user_login
				)
				: sprintf(
					/* translators: 1: NameID, 2: IdP slug, 3: username */
					__( 'SSO identity %1$s (%2$s) linked to %3$s by an administrator.', 'open-access-sso' ),
					$name_id,
					$idp_slug,
					$user->user_login
				),
			array(
				'user_id'  => $user_id,
				'username' => $user->user_login,
				'idp_slug' => $idp_slug,
				'name_id'  => $name_id,
			)
		);

		/**
		 * Fires after an administrator binds a WordPress user to an SSO identity.
		 *
		 * @since 2.5.0
		 *
		 * @param int    $user_id    The WordPress user that now holds the identity.
		 * @param string $name_id    The SAML NameID.
		 * @param string $idp_slug   Slug of the Identity Provider.
		 * @param array  $idp_config The IdP configuration array.
		 */
		do_action( 'oasso_identity_linked', $user_id, $name_id, $idp_slug, $idp_config );

		return true;
	}

	/**
	 * Release a WordPress user's SSO identity.
	 *
	 * @since 2.5.0
	 *
	 * @param int $user_id The WordPress user to unlink.
	 *
	 * @return true|\WP_Error True on success, WP_Error describing the refusal.
	 */
	public static function unlink( int $user_id ) {
		if ( ! current_user_can( 'manage_options' ) || ! current_user_can( 'edit_user', $user_id ) ) {
			return new \WP_Error(
				'oasso_link_denied',
				__( 'You do not have permission to change SSO identity linkage.', 'open-access-sso' )
			);
		}

		$user = get_user_by( 'id', $user_id );
		if ( ! $user instanceof \WP_User ) {
			return new \WP_Error(
				'oasso_link_no_user',
				__( 'That WordPress user does not exist.', 'open-access-sso' )
			);
		}

		$name_id  = (string) get_user_meta( $user_id, 'oasso_name_id', true );
		$idp_slug = (string) get_user_meta( $user_id, 'oasso_idp', true );

		if ( '' === $name_id && '' === $idp_slug ) {
			return new \WP_Error(
				'oasso_unlink_not_linked',
				__( 'That user is not linked to an SSO identity.', 'open-access-sso' )
			);
		}

		delete_user_meta( $user_id, 'oasso_name_id' );
		delete_user_meta( $user_id, 'oasso_idp' );

		Audit_Log::log(
			'identity_unlinked',
			sprintf(
				/* translators: 1: NameID, 2: IdP slug, 3: username */
				__( 'SSO identity %1$s (%2$s) unlinked from %3$s by an administrator.', 'open-access-sso' ),
				$name_id,
				$idp_slug,
				$user->user_login
			),
			array(
				'user_id'  => $user_id,
				'username' => $user->user_login,
				'idp_slug' => $idp_slug,
				'name_id'  => $name_id,
			)
		);

		$idp_config = oasso_get_idp_config( $idp_slug );

		/**
		 * Fires after an administrator releases a user's SSO identity.
		 *
		 * Fires AFTER the meta is deleted and carries the identity that was
		 * removed, so a listener can still act on it.
		 *
		 * @since 2.5.0
		 *
		 * @param int    $user_id    The WordPress user that held the identity.
		 * @param string $name_id    The SAML NameID that was removed.
		 * @param string $idp_slug   Slug of the Identity Provider.
		 * @param array  $idp_config The IdP configuration array (empty if the IdP is gone).
		 */
		do_action( 'oasso_identity_unlinked', $user_id, $name_id, $idp_slug, is_array( $idp_config ) ? $idp_config : array() );

		return true;
	}

	/**
	 * Every user currently holding an identity.
	 *
	 * Same meta keys and AND relation as the primary lookup in
	 * `Login_Handler::find_existing_user()`, but WITHOUT that lookup's
	 * `number => 1`: the login path wants one row, this one must see every
	 * holder so link() can release all of them — a pair that somehow gained
	 * two holders (pre-2.5.0 data, a direct write) would otherwise keep one.
	 *
	 * @since 3.1.1
	 *
	 * @param string $name_id  The SAML NameID.
	 * @param string $idp_slug Slug of the Identity Provider.
	 *
	 * @return \WP_User[]
	 */
	private static function find_holders( string $name_id, string $idp_slug ): array {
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
			)
		);

		return array_values( array_filter( is_array( $users ) ? $users : array(), static fn( $u ) => $u instanceof \WP_User ) );
	}

	/**
	 * The first user holding an identity, if any.
	 *
	 * @since 2.5.0
	 * @since 3.1.1 Thin wrapper over find_holders().
	 *
	 * @param string $name_id  The SAML NameID.
	 * @param string $idp_slug Slug of the Identity Provider.
	 *
	 * @return \WP_User|null
	 */
	private static function find_holder( string $name_id, string $idp_slug ): ?\WP_User {
		return self::find_holders( $name_id, $idp_slug )[0] ?? null;
	}

	/*
	|----------------------------------------------------------------------
	| Profile UI
	|----------------------------------------------------------------------
	*/

	/**
	 * Render the SSO Identity section on a user profile.
	 *
	 * Administrators only. This hook also fires on a subscriber's own profile,
	 * where the section must not appear at all — not even read-only — because
	 * it lists other people's captured sign-in identities.
	 *
	 * @since 2.5.0
	 *
	 * @param \WP_User $user The user whose profile is being shown.
	 *
	 * @return void
	 */
	public function render_profile_section( $user ): void {
		if ( ! $user instanceof \WP_User || ! current_user_can( 'manage_options' ) ) {
			return;
		}

		$linked_name_id = (string) get_user_meta( $user->ID, 'oasso_name_id', true );
		$linked_idp     = (string) get_user_meta( $user->ID, 'oasso_idp', true );
		$candidates     = self::all();
		$idp_configs    = ( new IdP_Config() )->list_all();

		include oasso_plugin_dir( 'admin/views/partials/user-sso-identity.php' );
	}

	/**
	 * Handle a submitted link/unlink from the profile screen.
	 *
	 * Fires on every profile save, so it must return immediately unless our
	 * own control was submitted.
	 *
	 * @since 2.5.0
	 *
	 * @param int $user_id The user being saved.
	 *
	 * @return void
	 */
	public function handle_profile_save( $user_id ): void {
		if ( ! isset( $_POST['oasso_link_action'] ) ) {
			return;
		}

		$user_id = (int) $user_id;

		if ( ! current_user_can( 'manage_options' ) || ! current_user_can( 'edit_user', $user_id ) ) {
			return;
		}

		// Request-context guard; the remaining invariants live inside link().
		check_admin_referer( 'oasso-link-identity', 'oasso_link_nonce' );

		$action = sanitize_key( wp_unslash( $_POST['oasso_link_action'] ) );

		if ( 'unlink' === $action ) {
			$result = self::unlink( $user_id );
			self::stash_notice( $result, __( 'SSO identity unlinked.', 'open-access-sso' ) );
			return;
		}

		if ( 'link' !== $action ) {
			return;
		}

		$name_id  = isset( $_POST['oasso_link_name_id'] ) ? sanitize_text_field( wp_unslash( $_POST['oasso_link_name_id'] ) ) : '';
		$idp_slug = isset( $_POST['oasso_link_idp'] ) ? oasso_sanitize_slug( wp_unslash( $_POST['oasso_link_idp'] ) ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- oasso_sanitize_slug() is our own sanitizer (helpers.php), not one PHPCS recognises by name; request context is nonce-checked above via check_admin_referer().

		// Note the holder BEFORE linking so the notice can name a move.
		$previous = self::find_holder( $name_id, $idp_slug );
		$result   = self::link( $user_id, $name_id, $idp_slug );

		if ( true === $result && $previous instanceof \WP_User && $previous->ID !== $user_id ) {
			$user = get_user_by( 'id', $user_id );
			self::stash_notice(
				$result,
				sprintf(
					/* translators: 1: NameID, 2: IdP slug, 3: previous username, 4: new username */
					__( 'SSO identity %1$s (%2$s) moved from %3$s to %4$s.', 'open-access-sso' ),
					$name_id,
					$idp_slug,
					$previous->user_login,
					$user instanceof \WP_User ? $user->user_login : (string) $user_id
				)
			);
			return;
		}

		self::stash_notice( $result, __( 'SSO identity linked.', 'open-access-sso' ) );
	}

	/**
	 * Park a one-shot admin notice for the acting administrator.
	 *
	 * The profile-update hooks run before the redirect, so the outcome has to
	 * survive one request.
	 *
	 * @since 2.5.0
	 *
	 * @param true|\WP_Error $result          Outcome of the link/unlink call.
	 * @param string         $success_message Message to show when it succeeded.
	 *
	 * @return void
	 */
	private static function stash_notice( $result, string $success_message ): void {
		set_transient(
			'oasso_link_notice_' . get_current_user_id(),
			is_wp_error( $result )
				? array( 'type' => 'error', 'message' => $result->get_error_message() )
				: array( 'type' => 'success', 'message' => $success_message ),
			60
		);
	}

	/**
	 * Show and clear the one-shot notice.
	 *
	 * @since 2.5.0
	 *
	 * @return void
	 */
	public function render_link_notice(): void {
		$key    = 'oasso_link_notice_' . get_current_user_id();
		$notice = get_transient( $key );

		if ( empty( $notice ) || ! is_array( $notice ) ) {
			return;
		}

		delete_transient( $key );

		printf(
			'<div class="notice notice-%1$s is-dismissible"><p>%2$s</p></div>',
			esc_attr( 'error' === $notice['type'] ? 'error' : 'success' ),
			esc_html( (string) $notice['message'] )
		);
	}
}
