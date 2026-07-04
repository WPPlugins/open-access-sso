<?php
/**
 * Certificate Checker — X.509 certificate auto-rotation utility.
 *
 * Fetches IdP metadata, extracts signing certificates, compares against
 * stored certs, and applies the configured rotation strategy.
 *
 * @package OpenAccessSSO
 * @since   1.2.0
 */

namespace OpenAccessSSO; // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedNamespaceFound -- OpenAccessSSO is the plugin's unique namespace (a valid prefix per the WP plugin guidelines).

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Cert_Checker {

	/**
	 * Checks the IdP metadata URL for new signing certificates.
	 *
	 * Fetches the IdP metadata, extracts signing certificates, and compares
	 * them against the currently stored certificate fingerprint. Returns a
	 * status array describing the result.
	 *
	 * @since  1.2.0
	 *
	 * @param  string $idp_slug The IdP identifier slug.
	 * @return array {
	 *     @type string $status    One of 'error', 'unchanged', or 'new_cert_found'.
	 *     @type array  $new_certs List of new cert arrays, each with 'cert' and 'fingerprint' keys.
	 *     @type string $message   Human-readable result message.
	 * }
	 */
	public static function check( string $idp_slug ): array {
		$config = oasso_get_idp_config( $idp_slug );

		if ( ! $config || empty( $config['entity_id'] ) ) {
			return array(
				'status'    => 'error',
				'new_certs' => array(),
				'message'   => __( 'IdP not found or has no entity ID.', 'open-access-sso' ),
			);
		}

		$metadata_url = ! empty( $config['metadata_url'] ) ? $config['metadata_url'] : $config['entity_id'];

		if ( ! filter_var( $metadata_url, FILTER_VALIDATE_URL ) ) {
			return array(
				'status'    => 'error',
				'new_certs' => array(),
				'message'   => __( 'No valid metadata URL configured. Set a Metadata URL on the IdP edit page.', 'open-access-sso' ),
			);
		}

		$response = wp_remote_get( $metadata_url, array(
			'sslverify' => true,
			'timeout'   => 15,
		) );

		if ( is_wp_error( $response ) ) {
			return array(
				'status'    => 'error',
				'new_certs' => array(),
				'message'   => sprintf(
					/* translators: %s: HTTP/network error message returned by wp_remote_get */
					__( 'Failed to fetch metadata: %s', 'open-access-sso' ),
					$response->get_error_message()
				),
			);
		}

		$body = wp_remote_retrieve_body( $response );
		if ( empty( $body ) ) {
			return array(
				'status'    => 'error',
				'new_certs' => array(),
				'message'   => __( 'Empty response from metadata URL.', 'open-access-sso' ),
			);
		}

		$remote_certs = array_unique( self::extract_signing_certs( $body ) );
		if ( empty( $remote_certs ) ) {
			return array(
				'status'    => 'error',
				'new_certs' => array(),
				'message'   => __( 'No signing certificates found in metadata.', 'open-access-sso' ),
			);
		}

		$stored_fingerprint = $config['cert_fingerprint'] ?? '';
		$new_certs          = array();

		foreach ( $remote_certs as $cert_b64 ) {
			$fingerprint = self::compute_fingerprint( $cert_b64 );
			if ( $fingerprint !== $stored_fingerprint ) {
				$already_pending = false;
				foreach ( $config['pending_certificates'] ?? array() as $pending ) {
					if ( $pending['fingerprint'] === $fingerprint ) {
						$already_pending = true;
						break;
					}
				}
				if ( ! $already_pending ) {
					$new_certs[] = array(
						'cert'        => $cert_b64,
						'fingerprint' => $fingerprint,
					);
				}
			}
		}

		$idp_config_model = new IdP_Config();
		$config['last_cert_check'] = gmdate( 'c' );
		$idp_config_model->save( $idp_slug, $config );

		if ( empty( $new_certs ) ) {
			return array(
				'status'    => 'unchanged',
				'new_certs' => array(),
				'message'   => __( 'Certificate is up to date.', 'open-access-sso' ),
			);
		}

		return array(
			'status'    => 'new_cert_found',
			'new_certs' => $new_certs,
			'message'   => sprintf(
				/* translators: %d: number of new certificates detected */
				_n(
					'%d new certificate detected.',
					'%d new certificates detected.',
					count( $new_certs ),
					'open-access-sso'
				),
				count( $new_certs )
			),
		);
	}

	/**
	 * Applies the configured certificate rotation strategy for new certificates.
	 *
	 * Depending on the IdP's cert_rotation_strategy setting, this method will
	 * auto-trust, queue for grace period, queue for approval, or notify the admin.
	 *
	 * @since  1.2.0
	 *
	 * @param  string $idp_slug  The IdP identifier slug.
	 * @param  array  $new_certs List of new cert arrays, each with 'cert' and 'fingerprint' keys.
	 * @return array {
	 *     @type string $action  One of 'trusted', 'grace_period', 'queued', or 'notified'.
	 *     @type string $message Human-readable result message.
	 * }
	 */
	public static function apply_strategy( string $idp_slug, array $new_certs ): array {
		$config   = oasso_get_idp_config( $idp_slug );
		$strategy = $config['cert_rotation_strategy'] ?? 'manual';
		$name     = $config['name'] ?? $idp_slug;

		$idp_config_model = new IdP_Config();

		// Certificate pinning always wins over the rotation strategy: a pinned
		// IdP is never rotated unattended (that silent self-update was the
		// CWE-295 bug). Queue the new cert(s) for explicit admin approval
		// instead — expires_at=null means "never auto-promoted".
		if ( ! empty( $config['cert_pinned'] ) ) {
			$now     = new \DateTimeImmutable( 'now', new \DateTimeZone( 'UTC' ) );
			$pending = $config['pending_certificates'] ?? array();
			foreach ( $new_certs as $cert ) {
				$pending[] = array(
					'cert'        => $cert['cert'],
					'fingerprint' => $cert['fingerprint'],
					'detected_at' => $now->format( 'c' ),
					'expires_at'  => null,
				);
			}
			$config['pending_certificates'] = $pending;
			$idp_config_model->save( $idp_slug, $config );

			$fingerprints = array_column( $new_certs, 'fingerprint' );
			self::record_pin_alert( $idp_slug, $fingerprints );
			Hook_API::fire_cert_rotation_blocked( $idp_slug, $config, $fingerprints );

			self::send_notification(
				$name,
				__( 'A new certificate was detected, but this IdP is pinned so it was NOT rotated. Sign-ins will fail if the IdP has already switched certificates. Review and approve the pending certificate in the IdP settings.', 'open-access-sso' ),
				$idp_slug
			);

			return array(
				'action'  => 'pin_blocked',
				'message' => __( 'Certificate pinned — new certificate queued for approval; not rotated.', 'open-access-sso' ),
			);
		}

		switch ( $strategy ) {
			case 'auto_trust':
				$config['certificate'] = $new_certs[0]['cert'];
				$config['cert_fingerprint'] = $new_certs[0]['fingerprint'];
				$idp_config_model->save( $idp_slug, $config );

				self::send_notification(
					$name,
					sprintf(
						/* translators: %s: truncated SHA-256 certificate fingerprint */
						__( 'Certificate auto-trusted. New fingerprint: %s', 'open-access-sso' ),
						self::truncate_fingerprint( $new_certs[0]['fingerprint'] )
					),
					$idp_slug
				);

				return array(
					'action'  => 'trusted',
					'message' => __( 'New certificate auto-trusted.', 'open-access-sso' ),
				);

			case 'grace_period':
				$grace_days = $config['cert_grace_days'] ?? 7;
				$now        = new \DateTimeImmutable( 'now', new \DateTimeZone( 'UTC' ) );
				$expires_at = $now->modify( "+{$grace_days} days" )->format( 'c' );

				$pending = $config['pending_certificates'] ?? array();
				foreach ( $new_certs as $cert ) {
					$pending[] = array(
						'cert'        => $cert['cert'],
						'fingerprint' => $cert['fingerprint'],
						'detected_at' => $now->format( 'c' ),
						'expires_at'  => $expires_at,
					);
				}
				$config['pending_certificates'] = $pending;
				$idp_config_model->save( $idp_slug, $config );

				self::send_notification(
					$name,
					sprintf(
						/* translators: %d: number of grace-period days during which both old and new certificates are trusted */
						__( 'New certificate detected and placed in grace period (%d days). Both old and new certificates will be trusted.', 'open-access-sso' ),
						$grace_days
					),
					$idp_slug
				);

				return array(
					'action'  => 'grace_period',
					'message' => sprintf(
						/* translators: %d: number of grace-period days configured for this IdP */
						__( 'Certificate placed in grace period (%d days).', 'open-access-sso' ),
						$grace_days
					),
				);

			case 'require_approval':
				$now     = new \DateTimeImmutable( 'now', new \DateTimeZone( 'UTC' ) );
				$pending = $config['pending_certificates'] ?? array();
				foreach ( $new_certs as $cert ) {
					$pending[] = array(
						'cert'        => $cert['cert'],
						'fingerprint' => $cert['fingerprint'],
						'detected_at' => $now->format( 'c' ),
						'expires_at'  => null,
					);
				}
				$config['pending_certificates'] = $pending;
				$idp_config_model->save( $idp_slug, $config );

				self::send_notification(
					$name,
					__( 'New certificate detected and requires your approval. Please review it in the IdP settings.', 'open-access-sso' ),
					$idp_slug
				);

				return array(
					'action'  => 'queued',
					'message' => __( 'Certificate queued for admin approval.', 'open-access-sso' ),
				);

			case 'manual':
			default:
				self::send_notification(
					$name,
					__( 'A new certificate was detected. Manual re-import is required.', 'open-access-sso' ),
					$idp_slug
				);

				return array(
					'action'  => 'notified',
					'message' => __( 'Admin notified. Manual re-import required.', 'open-access-sso' ),
				);
		}
	}

	/**
	 * Promotes or expires pending certificates that have passed their grace period.
	 *
	 * Iterates all IdPs configured with the 'grace_period' strategy, promotes
	 * any pending certificates whose expiry time has passed, and sends a
	 * notification for each promotion.
	 *
	 * @since  1.2.0
	 *
	 * @return void
	 */
	public static function process_grace_periods(): void {
		$idp_list         = oasso_get_idp_list();
		$idp_config_model = new IdP_Config();
		$now              = new \DateTimeImmutable( 'now', new \DateTimeZone( 'UTC' ) );

		foreach ( $idp_list as $slug ) {
			$config  = oasso_get_idp_config( $slug );
			$pending = $config['pending_certificates'] ?? array();

			if ( empty( $pending ) || 'grace_period' !== ( $config['cert_rotation_strategy'] ?? 'manual' ) ) {
				continue;
			}

			// Pinned IdPs never auto-promote. Convert any timed grace entries
			// (queued before pinning/upgrade) to approval-required exactly once;
			// the null expires_at keeps them out of the promotion loop below on
			// later runs, so alerts/notifications don't repeat.
			if ( ! empty( $config['cert_pinned'] ) ) {
				$converted     = array();
				$changed       = false;
				$converted_fps = array();
				foreach ( $pending as $entry ) {
					if ( ! empty( $entry['expires_at'] ) ) {
						$entry['expires_at'] = null;
						$changed             = true;
						// Only entries actually flipped THIS run are newly-alerted;
						// entries already null were alerted on a prior run and must
						// not be re-reported (over-counts "blocked rotation" alerts).
						$converted_fps[] = $entry['fingerprint'] ?? '';
					}
					$converted[] = $entry;
				}

				if ( $changed ) {
					$config['pending_certificates'] = $converted;
					$idp_config_model->save( $slug, $config );

					self::record_pin_alert( $slug, $converted_fps );
					Hook_API::fire_cert_rotation_blocked( $slug, $config, $converted_fps );

					self::send_notification(
						$config['name'] ?? $slug,
						__( 'A certificate was queued for grace-period rotation, but this IdP is pinned so it will NOT be promoted automatically. Review and approve it in the IdP settings.', 'open-access-sso' ),
						$slug
					);
				}
				continue;
			}

			$remaining = array();
			$promoted  = false;

			foreach ( $pending as $entry ) {
				if ( empty( $entry['expires_at'] ) ) {
					$remaining[] = $entry;
					continue;
				}

				$expires = new \DateTimeImmutable( $entry['expires_at'] );
				if ( $now >= $expires ) {
					$config['certificate']      = $entry['cert'];
					$config['cert_fingerprint'] = $entry['fingerprint'];
					$promoted = true;

					self::send_notification(
						$config['name'] ?? $slug,
						sprintf(
							/* translators: %s: truncated SHA-256 fingerprint of the certificate that was just promoted to active */
							__( 'Grace period expired. Certificate promoted: %s', 'open-access-sso' ),
							self::truncate_fingerprint( $entry['fingerprint'] )
						),
						$slug
					);
				} else {
					$remaining[] = $entry;
				}
			}

			if ( $promoted ) {
				$config['pending_certificates'] = $remaining;
				$idp_config_model->save( $slug, $config );
			}
		}
	}

	/**
	 * Runs scheduled certificate checks for all IdPs with cron enabled.
	 *
	 * Iterates all IdPs, checks whether a certificate check is due based on
	 * each IdP's configured schedule (daily or weekly), and triggers a check
	 * and strategy application if new certificates are found.
	 *
	 * @since  1.2.0
	 *
	 * @return void
	 */
	public static function cron_check_all(): void {
		$idp_list = oasso_get_idp_list();
		$now      = new \DateTimeImmutable( 'now', new \DateTimeZone( 'UTC' ) );

		foreach ( $idp_list as $slug ) {
			$config   = oasso_get_idp_config( $slug );
			$schedule = $config['cert_rotation_cron'] ?? 'disabled';

			if ( 'disabled' === $schedule ) {
				continue;
			}

			$last_check = $config['last_cert_check'] ?? '';
			if ( ! empty( $last_check ) ) {
				$last     = new \DateTimeImmutable( $last_check );
				$interval = 'weekly' === $schedule ? 'P7D' : 'P1D';
				$next_due = $last->add( new \DateInterval( $interval ) );

				if ( $now < $next_due ) {
					continue;
				}
			}

			$result = self::check( $slug );

			if ( 'new_cert_found' === $result['status'] && ! empty( $result['new_certs'] ) ) {
				self::apply_strategy( $slug, $result['new_certs'] );
			} elseif ( 'error' === $result['status'] ) {
				$idp_name = $config['name'] ?? $slug;
				self::send_notification(
					$idp_name,
					sprintf(
						/* translators: %s: error message describing why the certificate check failed */
						__( 'Certificate check failed: %s', 'open-access-sso' ),
						$result['message']
					),
					$slug
				);
			}
		}
	}

	/**
	 * Extracts base64-encoded signing certificates from SAML metadata XML.
	 *
	 * Parses the XML body and queries for X509Certificate nodes within signing
	 * KeyDescriptor elements. Falls back to any KeyDescriptor if no explicit
	 * signing-use ones are found.
	 *
	 * @since  1.2.0
	 *
	 * @param  string $xml_body Raw XML string of IdP metadata.
	 * @return array List of base64-encoded DER certificate strings.
	 */
	private static function extract_signing_certs( string $xml_body ): array {
		// Parse via the shared hardened helper, which rejects DOCTYPE/DTD
		// declarations (internal-entity-expansion DoS) in addition to libxml's
		// external-entity defenses. See oasso_parse_xml_safely() in includes/helpers.php.
		try {
			$doc = oasso_parse_xml_safely( $xml_body );
		} catch ( \RuntimeException $e ) {
			return array();
		}

		$xpath = new \DOMXPath( $doc );
		$xpath->registerNamespace( 'md', 'urn:oasis:names:tc:SAML:2.0:metadata' );
		$xpath->registerNamespace( 'ds', 'http://www.w3.org/2000/09/xmldsig#' );

		$certs = array();

		$nodes = $xpath->query( '//md:KeyDescriptor[@use="signing"]/ds:KeyInfo/ds:X509Data/ds:X509Certificate' );

		if ( 0 === $nodes->length ) {
			$nodes = $xpath->query( '//md:KeyDescriptor[not(@use) or @use="signing"]/ds:KeyInfo/ds:X509Data/ds:X509Certificate' );
		}

		foreach ( $nodes as $node ) {
			$cert_b64 = preg_replace( '/\s+/', '', $node->textContent );
			if ( ! empty( $cert_b64 ) ) {
				$certs[] = $cert_b64;
			}
		}

		return $certs;
	}

	/**
	 * Computes a colon-delimited SHA-256 fingerprint from a base64-encoded DER certificate.
	 *
	 * @since  1.2.0
	 *
	 * @param  string $cert_b64 Base64-encoded DER certificate string.
	 * @return string Colon-delimited uppercase hex fingerprint, or empty string on decode failure.
	 */
	private static function compute_fingerprint( string $cert_b64 ): string {
		return IdP_Config::compute_cert_fingerprint( $cert_b64 );
	}

	/**
	 * Truncates a colon-delimited fingerprint to the first 8 octets followed by ellipsis.
	 *
	 * @since  1.2.0
	 *
	 * @param  string $fingerprint Full colon-delimited fingerprint string.
	 * @return string Truncated fingerprint, or the original if 8 or fewer octets.
	 */
	private static function truncate_fingerprint( string $fingerprint ): string {
		$parts = explode( ':', $fingerprint );
		if ( count( $parts ) <= 8 ) {
			return $fingerprint;
		}
		return implode( ':', array_slice( $parts, 0, 8 ) ) . '...';
	}

	/**
	 * Option storing per-IdP "rotation blocked by pin" alerts rendered as
	 * persistent admin notices (email alone is too easy to miss for a
	 * change that can take SSO down).
	 *
	 * @since 2.3.0
	 */
	public const PIN_ALERTS_OPTION = 'oasso_cert_pin_alerts';

	/**
	 * Record (or extend) the blocked-rotation alert for an IdP.
	 *
	 * @since 2.3.0
	 *
	 * @param string $idp_slug     The IdP identifier slug.
	 * @param array  $fingerprints Fingerprints of the blocked certificate(s).
	 * @return void
	 */
	public static function record_pin_alert( string $idp_slug, array $fingerprints ): void {
		$alerts = get_option( self::PIN_ALERTS_OPTION, array() );
		if ( ! is_array( $alerts ) ) {
			$alerts = array();
		}

		$existing = $alerts[ $idp_slug ]['fingerprints'] ?? array();

		$alerts[ $idp_slug ] = array(
			'fingerprints' => array_values( array_unique( array_merge( $existing, $fingerprints ) ) ),
			'detected_at'  => $alerts[ $idp_slug ]['detected_at'] ?? gmdate( 'c' ),
		);

		update_option( self::PIN_ALERTS_OPTION, $alerts, false );
	}

	/**
	 * Clear the blocked-rotation alert for an IdP (admin acted on it).
	 *
	 * @since 2.3.0
	 *
	 * @param string $idp_slug The IdP identifier slug.
	 * @return void
	 */
	public static function clear_pin_alert( string $idp_slug ): void {
		$alerts = get_option( self::PIN_ALERTS_OPTION, array() );
		if ( ! is_array( $alerts ) || ! isset( $alerts[ $idp_slug ] ) ) {
			return;
		}

		unset( $alerts[ $idp_slug ] );
		update_option( self::PIN_ALERTS_OPTION, $alerts, false );
	}

	/**
	 * Sends an email notification to the WordPress admin about a certificate event.
	 *
	 * @since  1.2.0
	 *
	 * @param  string $idp_name  Human-readable IdP name for the email subject.
	 * @param  string $body_text The notification message body text.
	 * @param  string $idp_slug  Optional IdP slug used to build a manage URL. Default empty string.
	 * @return void
	 */
	private static function send_notification( string $idp_name, string $body_text, string $idp_slug = '' ): void {
		$to      = get_option( 'admin_email' );
		$subject = sprintf(
			/* translators: %s: human-readable name of the IdP whose certificate changed */
			__( '[Open Access SSO] Certificate update for %s', 'open-access-sso' ),
			$idp_name
		);
		$manage_url = $idp_slug
			? admin_url( 'admin.php?page=open-access-sso&tab=idp&action=edit&idp=' . $idp_slug )
			: admin_url( 'admin.php?page=open-access-sso&tab=idp' );
		$body = $body_text . "\n\n" . sprintf(
			/* translators: %s: admin URL to manage this IdP's settings */
			__( 'Manage this IdP: %s', 'open-access-sso' ),
			$manage_url
		);

		wp_mail( $to, $subject, $body );
	}
}
