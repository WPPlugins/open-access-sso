<?php
/**
 * SAML provider fields for the IdP edit screen.
 *
 * Moved verbatim out of page-idp-edit.php when the edit screen split into
 * shared fields plus a protocol partial (2.8.0), so that diff reads as a
 * pure move — nothing in this block's logic changed.
 *
 * Included from page-idp-edit.php, which owns the surrounding <table>,
 * the oasso-save-idp nonce and the capability check. Relies on variables
 * already set up by the including file: $config, $is_edit, $idp_slug,
 * $nameid_formats.
 *
 * @package OpenAccessSSO
 * @since   3.0.0
 */

// Prevent direct access.
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound -- View partials are include()d inside Admin render methods; their variables are method-scoped locals, not globals.
?>
				<tr>
					<th scope="row">
						<label for="idp_entity_id"><?php esc_html_e( 'Entity ID', 'open-access-sso' ); ?></label>
					</th>
					<td>
						<input type="url" name="idp_entity_id" id="idp_entity_id" class="regular-text"
								value="<?php echo esc_attr( $config['entity_id'] ); ?>"
								placeholder="https://idp.example.com/entity">
							<p class="description"><?php esc_html_e( 'The IdP\'s unique SAML identifier (the Issuer value in its responses). It must match what the IdP sends exactly, or assertions are rejected.', 'open-access-sso' ); ?></p>
					</td>
				</tr>

				<tr>
					<th scope="row">
						<label for="idp_metadata_url"><?php esc_html_e( 'Metadata URL', 'open-access-sso' ); ?></label>
					</th>
					<td>
						<input type="url" name="idp_metadata_url" id="idp_metadata_url" class="regular-text"
								value="<?php echo esc_attr( $config['metadata_url'] ?? '' ); ?>"
								placeholder="https://idp.example.com/metadata">
						<p class="description">
							<?php esc_html_e( 'Optional. The IdP metadata endpoint, used by the Certificate Management checks below to detect a rotated signing certificate. This is usually a different URL from the Entity ID.', 'open-access-sso' ); ?>
						</p>
					</td>
				</tr>

				<tr>
					<th scope="row">
						<label for="idp_sso_url"><?php esc_html_e( 'SSO URL', 'open-access-sso' ); ?></label>
					</th>
					<td>
						<input type="url" name="idp_sso_url" id="idp_sso_url" class="regular-text"
								value="<?php echo esc_attr( $config['sso_url'] ); ?>"
								placeholder="https://idp.example.com/sso">
						<p class="description">
							<?php esc_html_e( 'The IdP endpoint that this site sends the AuthnRequest to when starting login. Required for SSO to work.', 'open-access-sso' ); ?>
						</p>
					</td>
				</tr>

				<tr>
					<th scope="row">
						<label for="idp_slo_url"><?php esc_html_e( 'SLO URL', 'open-access-sso' ); ?></label>
					</th>
					<td>
						<input type="url" name="idp_slo_url" id="idp_slo_url" class="regular-text"
								value="<?php echo esc_attr( $config['slo_url'] ); ?>"
								placeholder="https://idp.example.com/slo">
						<p class="description">
							<?php esc_html_e( 'The IdP endpoint used for Single Logout. Optional; leave blank to log users out of WordPress only without notifying the IdP.', 'open-access-sso' ); ?>
						</p>
					</td>
				</tr>

				<tr>
					<th scope="row">
						<label for="idp_certificate"><?php esc_html_e( 'X.509 Certificate', 'open-access-sso' ); ?></label>
					</th>
					<td>
						<textarea name="idp_certificate" id="idp_certificate" rows="8" class="large-text code"
									placeholder="<?php esc_attr_e( 'Paste the IdP X.509 certificate here (PEM format or base64 body only).', 'open-access-sso' ); ?>"><?php echo esc_textarea( $config['certificate'] ); ?></textarea>
							<p class="description"><?php esc_html_e( 'The IdP\'s public signing certificate, used to verify SAML response signatures. Paste a full PEM block (including the BEGIN/END lines) or just the base64 body. Importing metadata fills this in for you.', 'open-access-sso' ); ?></p>
					</td>
				</tr>

				<?php if ( ! empty( $config['cert_fingerprint'] ) ) : ?>
				<tr>
					<th scope="row">
						<?php esc_html_e( 'Certificate Fingerprint', 'open-access-sso' ); ?>
					</th>
					<td>
						<code style="word-break: break-all;"><?php echo esc_html( $config['cert_fingerprint'] ); ?></code>
						<p class="description"><?php esc_html_e( 'SHA-256 fingerprint of the currently stored certificate.', 'open-access-sso' ); ?></p>
					</td>
				</tr>
				<?php endif; ?>

				<tr>
					<th scope="row">
						<?php esc_html_e( 'Certificate Pinning', 'open-access-sso' ); ?>
					</th>
					<td>
						<label for="idp_cert_pinned">
							<input type="checkbox" name="idp_cert_pinned" id="idp_cert_pinned" value="1"
									<?php checked( $config['cert_pinned'] ); ?>>
							<?php esc_html_e( 'Pin this certificate', 'open-access-sso' ); ?>
						</label>
						<p class="description">
							<?php esc_html_e( 'Pinning anchors this IdP to the fingerprint of the certificate on this form at the moment you save. Signature verification fails if the stored certificate ever stops matching that anchor, and automatic rotation (Auto Trust / Grace Period) is disabled — a rotated certificate is queued for your approval instead. Only explicit actions move the anchor: saving this form, approving a pending certificate, or re-importing metadata.', 'open-access-sso' ); ?>
						</p>
					</td>
				</tr>

				<?php if ( ! empty( $config['cert_pinned'] ) && ! empty( $config['pinned_fingerprint'] ) ) : ?>
				<tr>
					<th scope="row">
						<?php esc_html_e( 'Pinned Fingerprint (anchor)', 'open-access-sso' ); ?>
					</th>
					<td>
						<code style="word-break: break-all;"><?php echo esc_html( $config['pinned_fingerprint'] ); ?></code>
						<p class="description"><?php esc_html_e( 'The fingerprint this IdP is anchored to. Compare it with the certificate fingerprint above; they match on a healthy install.', 'open-access-sso' ); ?></p>
						<?php if ( ( $config['cert_fingerprint'] ?? '' ) !== $config['pinned_fingerprint'] ) : ?>
						<p style="color: #d63638; font-weight: 600;">
							<?php esc_html_e( 'Warning: the stored certificate does not match the pinned fingerprint. SAML sign-ins for this IdP will fail until you re-save this form (re-pin) or restore the anchored certificate.', 'open-access-sso' ); ?>
						</p>
						<?php endif; ?>
					</td>
				</tr>
				<?php endif; ?>

				<!-- Certificate Management -->
				<tr>
					<th colspan="2">
						<h3 style="margin-bottom: 0;"><?php esc_html_e( 'Certificate Management', 'open-access-sso' ); ?></h3>
					</th>
				</tr>

				<tr>
					<th scope="row">
						<label for="cert_rotation_strategy"><?php esc_html_e( 'Rotation Strategy', 'open-access-sso' ); ?></label>
					</th>
					<td>
						<select name="cert_rotation_strategy" id="cert_rotation_strategy">
							<option value="manual" <?php selected( $config['cert_rotation_strategy'], 'manual' ); ?>>
								<?php esc_html_e( 'Manual', 'open-access-sso' ); ?>
							</option>
							<option value="auto_trust" <?php selected( $config['cert_rotation_strategy'], 'auto_trust' ); ?>>
								<?php esc_html_e( 'Auto Trust', 'open-access-sso' ); ?>
							</option>
							<option value="grace_period" <?php selected( $config['cert_rotation_strategy'], 'grace_period' ); ?>>
								<?php esc_html_e( 'Grace Period', 'open-access-sso' ); ?>
							</option>
							<option value="require_approval" <?php selected( $config['cert_rotation_strategy'], 'require_approval' ); ?>>
								<?php esc_html_e( 'Require Approval', 'open-access-sso' ); ?>
							</option>
						</select>
						<p id="oasso-pin-strategy-warning" style="color: #d63638; font-weight: 600; <?php echo ( ! empty( $config['cert_pinned'] ) && in_array( $config['cert_rotation_strategy'], array( 'auto_trust', 'grace_period' ), true ) ) ? '' : 'display:none;'; ?>">
							<?php esc_html_e( 'This IdP is pinned — Auto Trust and Grace Period cannot rotate its certificate. A new certificate will be queued for your approval instead.', 'open-access-sso' ); ?>
						</p>
						<p class="description">
							<?php esc_html_e( 'What to do when a new signing certificate is detected at the metadata URL. Manual: notify the admin and keep using the current certificate (re-import by hand). Auto Trust: replace the stored certificate immediately (overrides pinning — avoid for pinned IdPs). Grace Period: trust both old and new certificates for the number of days set below, then auto-promote the new one. Require Approval: queue the new certificate for you to approve under Pending Certificates before it is trusted (recommended for pinned IdPs).', 'open-access-sso' ); ?>
						</p>
					</td>
				</tr>

				<tr id="oasso-cert-grace-days-row" style="<?php echo 'grace_period' === $config['cert_rotation_strategy'] ? '' : 'display:none;'; ?>">
					<th scope="row">
						<label for="cert_grace_days"><?php esc_html_e( 'Grace Period Days', 'open-access-sso' ); ?></label>
					</th>
					<td>
						<input type="number" name="cert_grace_days" id="cert_grace_days"
							min="1" max="90" value="<?php echo absint( $config['cert_grace_days'] ); ?>"
							class="small-text">
						<p class="description">
							<?php esc_html_e( 'Number of days both old and new certificates are trusted simultaneously during rotation (1–90).', 'open-access-sso' ); ?>
						</p>
					</td>
				</tr>

				<tr>
					<th scope="row">
						<label for="cert_rotation_cron"><?php esc_html_e( 'Automatic Check', 'open-access-sso' ); ?></label>
					</th>
					<td>
						<select name="cert_rotation_cron" id="cert_rotation_cron">
							<option value="disabled" <?php selected( $config['cert_rotation_cron'], 'disabled' ); ?>>
								<?php esc_html_e( 'Disabled', 'open-access-sso' ); ?>
							</option>
							<option value="daily" <?php selected( $config['cert_rotation_cron'], 'daily' ); ?>>
								<?php esc_html_e( 'Daily', 'open-access-sso' ); ?>
							</option>
							<option value="weekly" <?php selected( $config['cert_rotation_cron'], 'weekly' ); ?>>
								<?php esc_html_e( 'Weekly', 'open-access-sso' ); ?>
							</option>
						</select>
						<p class="description">
							<?php esc_html_e( 'How often a scheduled background task fetches the Metadata URL above to look for a rotated certificate, applying the rotation strategy when one is found. Requires a Metadata URL to be set.', 'open-access-sso' ); ?>
						</p>
					</td>
				</tr>

				<?php if ( $is_edit ) : ?>
				<tr>
					<th scope="row">
						<?php esc_html_e( 'Check Now', 'open-access-sso' ); ?>
					</th>
					<td>
						<button type="button" class="button button-secondary oasso-cert-check-now"
							data-slug="<?php echo esc_attr( $idp_slug ); ?>"
							data-nonce="<?php echo esc_attr( wp_create_nonce( 'oasso-check-cert-' . $idp_slug ) ); ?>">
							<?php esc_html_e( 'Check Certificate', 'open-access-sso' ); ?>
						</button>
						<span class="oasso-cert-check-result" style="margin-left: 10px;"></span>
							<p class="description"><?php esc_html_e( 'Fetch the Metadata URL now and run the rotation strategy if a new certificate is found, without waiting for the scheduled check.', 'open-access-sso' ); ?></p>
						<?php if ( ! empty( $config['last_cert_check'] ) ) : ?>
						<p class="description">
							<?php
							printf(
								/* translators: %s: date/time of last check */
								esc_html__( 'Last checked: %s', 'open-access-sso' ),
								esc_html( $config['last_cert_check'] )
							);
							?>
						</p>
						<?php endif; ?>
					</td>
				</tr>
				<?php endif; ?>

				<?php if ( ! empty( $config['pending_certificates'] ) ) : ?>
				<tr>
					<th scope="row">
						<?php esc_html_e( 'Pending Certificates', 'open-access-sso' ); ?>
					</th>
					<td>
						<p class="description"><?php esc_html_e( 'New certificates detected at the metadata URL that are awaiting a decision. Approve one to make it the active signing certificate; reject one to discard it and keep the current certificate.', 'open-access-sso' ); ?></p>
							<table class="widefat striped">
							<thead>
								<tr>
									<th><?php esc_html_e( 'Fingerprint', 'open-access-sso' ); ?></th>
									<th><?php esc_html_e( 'Detected', 'open-access-sso' ); ?></th>
									<th><?php esc_html_e( 'Status', 'open-access-sso' ); ?></th>
									<th><?php esc_html_e( 'Actions', 'open-access-sso' ); ?></th>
								</tr>
							</thead>
							<tbody>
								<?php foreach ( $config['pending_certificates'] as $pending ) : ?>
								<tr>
									<td><code style="word-break:break-all;"><?php echo esc_html( $pending['fingerprint'] ?? '' ); ?></code></td>
									<td><?php echo esc_html( $pending['detected_at'] ?? '' ); ?></td>
									<td><?php echo esc_html( $pending['status'] ?? 'pending' ); ?></td>
									<td>
										<form method="post" action="<?php echo esc_url( admin_url( 'admin.php' ) ); ?>" style="display:inline;">
											<?php wp_nonce_field( 'oasso-cert-action-' . $idp_slug ); ?>
											<input type="hidden" name="oasso_action" value="approve_cert">
											<input type="hidden" name="idp_slug" value="<?php echo esc_attr( $idp_slug ); ?>">
											<input type="hidden" name="cert_fingerprint" value="<?php echo esc_attr( $pending['fingerprint'] ?? '' ); ?>">
											<button type="submit" class="button button-small button-primary">
												<?php esc_html_e( 'Approve', 'open-access-sso' ); ?>
											</button>
										</form>
										<form method="post" action="<?php echo esc_url( admin_url( 'admin.php' ) ); ?>" style="display:inline; margin-left: 4px;">
											<?php wp_nonce_field( 'oasso-cert-action-' . $idp_slug ); ?>
											<input type="hidden" name="oasso_action" value="reject_cert">
											<input type="hidden" name="idp_slug" value="<?php echo esc_attr( $idp_slug ); ?>">
											<input type="hidden" name="cert_fingerprint" value="<?php echo esc_attr( $pending['fingerprint'] ?? '' ); ?>">
											<button type="submit" class="button button-small">
												<?php esc_html_e( 'Reject', 'open-access-sso' ); ?>
											</button>
										</form>
									</td>
								</tr>
								<?php endforeach; ?>
							</tbody>
						</table>
					</td>
				</tr>
				<?php endif; ?>

				<tr>
					<th scope="row">
						<label for="idp_sso_binding"><?php esc_html_e( 'SSO Binding', 'open-access-sso' ); ?></label>
					</th>
					<td>
						<p class="description"><?php esc_html_e( 'How the AuthnRequest is sent to the SSO URL. HTTP-Redirect is the common default; choose HTTP-POST only if your IdP requires it. Match the binding the IdP advertises for its SSO endpoint.', 'open-access-sso' ); ?></p>
							<select name="idp_sso_binding" id="idp_sso_binding">
							<option value="redirect" <?php selected( $config['sso_binding'], 'redirect' ); ?>>
								<?php esc_html_e( 'HTTP-Redirect', 'open-access-sso' ); ?>
							</option>
							<option value="post" <?php selected( $config['sso_binding'], 'post' ); ?>>
								<?php esc_html_e( 'HTTP-POST', 'open-access-sso' ); ?>
							</option>
						</select>
					</td>
				</tr>

				<tr>
					<th scope="row">
						<label for="idp_slo_binding"><?php esc_html_e( 'SLO Binding', 'open-access-sso' ); ?></label>
					</th>
					<td>
						<p class="description"><?php esc_html_e( 'How logout messages are exchanged with the SLO URL. Only used when an SLO URL is set; match the binding the IdP advertises for its logout endpoint.', 'open-access-sso' ); ?></p>
							<select name="idp_slo_binding" id="idp_slo_binding">
							<option value="redirect" <?php selected( $config['slo_binding'], 'redirect' ); ?>>
								<?php esc_html_e( 'HTTP-Redirect', 'open-access-sso' ); ?>
							</option>
							<option value="post" <?php selected( $config['slo_binding'], 'post' ); ?>>
								<?php esc_html_e( 'HTTP-POST', 'open-access-sso' ); ?>
							</option>
						</select>
					</td>
				</tr>

				<tr>
					<th scope="row">
						<label for="idp_nameid_format"><?php esc_html_e( 'NameID Format', 'open-access-sso' ); ?></label>
					</th>
					<td>
						<p class="description"><?php esc_html_e( 'The NameID format this site requests for the user identifier in the AuthnRequest. It must be one the IdP supports. Email Address is the most common; persistent or transient formats supply an opaque ID rather than an email.', 'open-access-sso' ); ?></p>
							<select name="idp_nameid_format" id="idp_nameid_format">
							<?php foreach ( $nameid_formats as $value => $label ) : ?>
								<option value="<?php echo esc_attr( $value ); ?>" <?php selected( $config['nameid_format'], $value ); ?>>
									<?php echo esc_html( $label ); ?>
								</option>
							<?php endforeach; ?>
						</select>
					</td>
				</tr>
