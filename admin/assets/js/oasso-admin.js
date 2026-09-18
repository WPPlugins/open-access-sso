/**
 * Open Access SSO — Admin JavaScript
 *
 * Handles copy-to-clipboard, delete confirmation, file upload preview,
 * and form validation.
 *
 * @package OpenAccessSSO
 * @since   1.0.0
 */

( function () {
	'use strict';

	/**
	 * Initialise all admin behaviours once the DOM is ready.
	 */
	function init() {
		initCopyButtons();
		initCopyTextButtons();
		initDeleteConfirmation();
		initFileUploadPreview();
		initFormValidation();
		initResultToggles();
		initMediaPicker();
		initRedirectRules();
		initColorSync();
		initProtocolToggle();
		initCertStrategyToggle();
		initCertCheckNow();
		initAttrMappingDelegation();
		initMediaBatch();
		initMediaHealthActions();
		initBypassKeyReplace();
	}

	/* -----------------------------------------------------------------------
	 * Bypass Key — Replace toggle
	 *
	 * Purely a disclosure toggle. The key itself is generated server-side on
	 * WordPress's CSPRNG, so nothing secret is produced or held here.
	 * -------------------------------------------------------------------- */

	function initBypassKeyReplace() {
		var replaceBtn = document.getElementById( 'oasso-bypass-replace' );
		var entry      = document.getElementById( 'oasso-bypass-entry' );

		if ( ! replaceBtn || ! entry ) {
			return;
		}

		replaceBtn.addEventListener( 'click', function () {
			entry.style.display  = '';
			replaceBtn.style.display = 'none';
		} );
	}

	/* -----------------------------------------------------------------------
	 * Copy to Clipboard
	 * -------------------------------------------------------------------- */

	function initCopyButtons() {
		var buttons = document.querySelectorAll( '.oasso-copy-btn' );

		buttons.forEach( function ( btn ) {
			btn.addEventListener( 'click', function () {
				var targetId = btn.getAttribute( 'data-target' );
				var input    = document.getElementById( targetId );

				if ( ! input ) {
					return;
				}

				// Use the Clipboard API if available, fall back to execCommand.
				if ( navigator.clipboard && navigator.clipboard.writeText ) {
					navigator.clipboard.writeText( input.value ).then( function () {
						showCopied( btn );
					} );
				} else {
					input.select();
					document.execCommand( 'copy' );
					showCopied( btn );
				}
			} );
		} );
	}

	function initCopyTextButtons() {
		var buttons = document.querySelectorAll( '.oasso-copy-text-btn' );

		buttons.forEach( function ( btn ) {
			btn.addEventListener( 'click', function () {
				var text = btn.getAttribute( 'data-copy-text' ) || '';

				if ( ! text ) {
					return;
				}

				if ( navigator.clipboard && navigator.clipboard.writeText ) {
					navigator.clipboard.writeText( text ).then( function () {
						showCopied( btn );
					} );
				} else {
					var textarea = document.createElement( 'textarea' );
					textarea.value = text;
					document.body.appendChild( textarea );
					textarea.select();
					document.execCommand( 'copy' );
					document.body.removeChild( textarea );
					showCopied( btn );
				}
			} );
		} );
	}

	/**
	 * Briefly change button text to confirm a copy.
	 *
	 * @param {HTMLElement} btn The copy button element.
	 */
	function showCopied( btn ) {
		var original = btn.textContent;
		btn.textContent = 'Copied!';
		btn.classList.add( 'oasso-copied' );

		setTimeout( function () {
			btn.textContent = original;
			btn.classList.remove( 'oasso-copied' );
		}, 2000 );
	}

	/* -----------------------------------------------------------------------
	 * Delete Confirmation
	 * -------------------------------------------------------------------- */

	function initDeleteConfirmation() {
		var links = document.querySelectorAll( '.oasso-confirm-delete' );

		links.forEach( function ( link ) {
			link.addEventListener( 'click', function ( e ) {
				var message = link.getAttribute( 'data-confirm' ) || 'Are you sure you want to delete this item?';

				if ( ! window.confirm( message ) ) {
					e.preventDefault();
				}
			} );
		} );
	}

	/* -----------------------------------------------------------------------
	 * File Upload Preview
	 * -------------------------------------------------------------------- */

	function initFileUploadPreview() {
		var fileInput = document.getElementById( 'metadata_file' );

		if ( ! fileInput ) {
			return;
		}

		fileInput.addEventListener( 'change', function () {
			var nameSpan = fileInput.parentElement.querySelector( '.oasso-file-name' );

			if ( nameSpan && fileInput.files.length > 0 ) {
				nameSpan.textContent = fileInput.files[ 0 ].name;
			} else if ( nameSpan ) {
				nameSpan.textContent = '';
			}
		} );
	}

	/* -----------------------------------------------------------------------
	 * Test Result Row Toggles
	 * -------------------------------------------------------------------- */

	function initResultToggles() {
		var buttons = document.querySelectorAll( '.oasso-toggle-result' );

		buttons.forEach( function ( btn ) {
			btn.addEventListener( 'click', function () {
				var targetId = btn.getAttribute( 'data-target' );
				var row      = document.getElementById( targetId );

				if ( ! row ) {
					return;
				}

				var isOpen = row.style.display !== 'none';

				row.style.display = isOpen ? 'none' : 'table-row';
				row.classList.toggle( 'oasso-result-open', ! isOpen );
				btn.setAttribute( 'aria-expanded', isOpen ? 'false' : 'true' );
			} );
		} );
	}

	/* -----------------------------------------------------------------------
	 * Form Validation
	 * -------------------------------------------------------------------- */

	function initFormValidation() {
		var form = document.getElementById( 'oasso-idp-form' );

		if ( ! form ) {
			return;
		}

		form.addEventListener( 'submit', function ( e ) {
			var nameField = form.querySelector( '[name="idp_name"]' );

			if ( nameField && ! nameField.value.trim() ) {
				e.preventDefault();
				nameField.focus();
				alert( 'IdP Name is required.' );
			}
		} );
	}

	/* -----------------------------------------------------------------------
	 * Media Library Picker (Button Icon)
	 * -------------------------------------------------------------------- */

	function initMediaPicker() {
		var btn = document.querySelector( '.oasso-choose-icon' );

		if ( ! btn || typeof wp === 'undefined' || typeof wp.media === 'undefined' ) {
			return;
		}

		btn.addEventListener( 'click', function ( e ) {
			e.preventDefault();

			var frame = wp.media( {
				title: 'Choose Button Icon',
				button: { text: 'Use This Image' },
				multiple: false,
				library: { type: 'image' }
			} );

			frame.on( 'select', function () {
				var attachment = frame.state().get( 'selection' ).first().toJSON();
				var urlField   = document.getElementById( 'idp_button_icon_url' );

				if ( urlField ) {
					urlField.value = attachment.url;
				}

				// Show or update preview.
				var existing = btn.parentElement.querySelector( '.oasso-icon-preview' );
				if ( existing ) {
					existing.src = attachment.url;
				} else {
					var img = document.createElement( 'img' );
					img.src = attachment.url;
					img.alt = '';
					img.className = 'oasso-icon-preview';
					img.style.maxHeight = '32px';
					img.style.marginTop = '8px';
					img.style.display = 'block';
					btn.parentElement.appendChild( img );
				}
			} );

			frame.open();
		} );
	}

	/* -----------------------------------------------------------------------
	 * Redirect Rules — Attribute select helpers (global so onchange can reach them)
	 * -------------------------------------------------------------------- */

	// Delegated handler for redirect rule attribute select changes.
	document.addEventListener( 'change', function ( e ) {
		if ( ! e.target.matches( '[data-action="rule-attr-change"], .oasso-rule-attr-select' ) ) {
			return;
		}
		var wrapper = e.target.closest( '.oasso-rule-attr-key' );
		var hidden  = wrapper.querySelector( '.oasso-rule-attr-value' );
		var custom  = wrapper.querySelector( '.oasso-rule-attr-custom' );
		if ( e.target.value === '__custom__' ) {
			if ( custom ) { custom.style.display = ''; custom.focus(); }
			if ( hidden ) { hidden.value = custom ? custom.value : ''; }
		} else {
			if ( custom ) { custom.style.display = 'none'; }
			if ( hidden ) { hidden.value = e.target.value; }
		}
	} );

	// Delegated handler for redirect rule attribute text sync.
	document.addEventListener( 'input', function ( e ) {
		if ( ! e.target.matches( '[data-action="rule-attr-sync"], .oasso-rule-attr-text' ) ) {
			return;
		}
		var hidden = e.target.previousElementSibling;
		if ( hidden ) { hidden.value = e.target.value; }
	} );

	/* -----------------------------------------------------------------------
	 * Redirect Rules — Add / Remove / Toggle attribute key
	 * -------------------------------------------------------------------- */

	function initRedirectRules() {
		var addBtn = document.getElementById( 'oasso-add-redirect-rule' );
		var tbody  = document.getElementById( 'oasso-redirect-rules-body' );

		if ( ! addBtn || ! tbody ) {
			return;
		}

		// Build the attribute key cell HTML for new rows.
		function buildAttrKeyCell( idx ) {
			var cfg = window.oassoRedirectConfig || {};
			var knownAttrs = Array.isArray( cfg.knownAttrs ) ? cfg.knownAttrs : [];
			var inner = '<input type="hidden" name="oasso_redirect_rules[' + idx + '][attribute]" class="oasso-rule-attr-value" value="">';
			if ( knownAttrs.length > 0 ) {
				inner += '<select class="oasso-rule-attr-select" data-action="rule-attr-change">'
					+ '<option value="">-- Select --</option>';
				for ( var i = 0; i < knownAttrs.length; i++ ) {
					// knownAttrs are untrusted IdP-supplied attribute names — escape for
					// both the value="..." attribute and the option text before innerHTML
					// insertion (stored DOM XSS, SECURITY-AUDIT-2026-06-17).
					var a = knownAttrs[ i ];
					inner += '<option value="' + escAttrStr( a ) + '">' + escHtmlStr( a ) + '</option>';
				}
				inner += '<option value="__custom__">Custom...</option>'
					+ '</select>'
					+ '<input type="text" class="oasso-rule-attr-custom" value="" placeholder="Enter attribute name" style="display:none;">';
			} else {
				inner += '<input type="text" class="oasso-rule-attr-text" value="" placeholder="e.g. groups" data-action="rule-attr-sync">';
			}
			return '<td><div class="oasso-rule-attr-key" style="display:none;">' + inner + '</div></td>';
		}

		// Escape HTML for safe DOM insertion (element text context). Note: textContent
		// -> innerHTML escapes & < > but NOT the double quote, so it is NOT sufficient
		// for a double-quoted attribute value — use escAttrStr for that.
		function escHtmlStr( s ) {
			var d = document.createElement( 'div' );
			d.textContent = s;
			return d.innerHTML;
		}

		// Escape for a double-quoted HTML attribute value: adds the " escaping that
		// escHtmlStr omits, so untrusted strings cannot break out of value="...".
		function escAttrStr( s ) {
			return escHtmlStr( s ).replace( /"/g, '&quot;' );
		}

		// Build the value cell HTML for new rows (role select + text input + hidden).
		function buildValueCell( idx ) {
			var cfg = window.oassoRedirectConfig || {};
			var roles = ( cfg.wpRoles && typeof cfg.wpRoles === 'object' ) ? cfg.wpRoles : {};
			var html = '<td class="oasso-rule-value-cell">'
				+ '<input type="hidden" name="oasso_redirect_rules[' + idx + '][value]" class="oasso-rule-value-hidden" value="">'
				+ '<select class="oasso-rule-value-role">'
				+ '<option value="">-- Select Role --</option>';
			for ( var slug in roles ) {
				if ( roles.hasOwnProperty( slug ) ) {
					html += '<option value="' + escAttrStr( slug ) + '">' + escHtmlStr( roles[ slug ] ) + '</option>';
				}
			}
			html += '</select>'
				+ '<input type="text" class="oasso-rule-value-text" value="" placeholder="e.g. group-name" style="display:none;">'
				+ '</td>';
			return html;
		}

		// Add new rule row.
		addBtn.addEventListener( 'click', function () {
			var idx = tbody.querySelectorAll( 'tr' ).length;
			var row = document.createElement( 'tr' );
			row.className = 'oasso-redirect-rule-row';
			row.innerHTML = '<td>'
				+ '<select name="oasso_redirect_rules[' + idx + '][match_on]" class="oasso-rule-match-on">'
				+ '<option value="role">Role</option>'
				+ '<option value="attribute">SAML Attribute</option>'
				+ '</select></td>'
				+ buildAttrKeyCell( idx )
				+ '<td><select name="oasso_redirect_rules[' + idx + '][condition]">'
				+ '<option value="equals">Equals</option>'
				+ '<option value="contains">Contains</option>'
				+ '<option value="regex">Regex</option>'
				+ '</select></td>'
				+ buildValueCell( idx )
				+ '<td><input type="text" name="oasso_redirect_rules[' + idx + '][redirect]" placeholder="/dashboard"></td>'
				+ '<td><button type="button" class="button oasso-remove-redirect-rule">&times;</button></td>';
			tbody.appendChild( row );
		} );

		// Remove rule row (delegated).
		document.addEventListener( 'click', function ( e ) {
			if ( e.target.classList.contains( 'oasso-remove-redirect-rule' ) ) {
				e.target.closest( 'tr' ).remove();
			}
		} );

		// Toggle attribute key field visibility based on match_on.
		document.addEventListener( 'change', function ( e ) {
			if ( e.target.classList.contains( 'oasso-rule-match-on' ) ) {
				var row    = e.target.closest( 'tr' );
				var attrField = row.querySelector( '.oasso-rule-attr-key' );
				if ( attrField ) {
					attrField.style.display = ( e.target.value === 'attribute' ) ? '' : 'none';
				}

				// Toggle value field: role dropdown vs text input based on match_on.
				var valueCell = row.querySelector( '.oasso-rule-value-cell' );
				if ( valueCell ) {
					var roleSel = valueCell.querySelector( '.oasso-rule-value-role' );
					var textInp = valueCell.querySelector( '.oasso-rule-value-text' );
					var hidden  = valueCell.querySelector( '.oasso-rule-value-hidden' );
					if ( e.target.value === 'role' ) {
						if ( roleSel ) { roleSel.style.display = ''; }
						if ( textInp ) { textInp.style.display = 'none'; }
						if ( hidden && roleSel ) { hidden.value = roleSel.value; }
					} else {
						if ( roleSel ) { roleSel.style.display = 'none'; }
						if ( textInp ) { textInp.style.display = ''; }
						if ( hidden && textInp ) { hidden.value = textInp.value; }
					}
				}
			}
		} );

		// Sync role select to hidden value.
		document.addEventListener( 'change', function ( e ) {
			if ( e.target.classList.contains( 'oasso-rule-value-role' ) ) {
				var hidden = e.target.closest( '.oasso-rule-value-cell' ).querySelector( '.oasso-rule-value-hidden' );
				if ( hidden ) { hidden.value = e.target.value; }
			}
		} );

		// Sync text input to hidden value.
		document.addEventListener( 'input', function ( e ) {
			if ( e.target.classList.contains( 'oasso-rule-value-text' ) ) {
				var hidden = e.target.closest( '.oasso-rule-value-cell' ).querySelector( '.oasso-rule-value-hidden' );
				if ( hidden ) { hidden.value = e.target.value; }
			}
		} );
	}

	/* -----------------------------------------------------------------------
	 * Color Input Sync (color picker <-> hex text field)
	 * -------------------------------------------------------------------- */

	function initColorSync() {
		var colorPicker = document.getElementById( 'idp_button_bg_color_picker' );
		var hexInput    = document.getElementById( 'idp_button_bg_color' );

		if ( ! colorPicker || ! hexInput ) {
			return;
		}

		// Sync color picker -> hex text field (the canonical form field).
		colorPicker.addEventListener( 'input', function () {
			hexInput.value = colorPicker.value;
		} );

		// Sync hex text -> color picker.
		hexInput.addEventListener( 'input', function () {
			if ( /^#[0-9a-fA-F]{6}$/.test( hexInput.value ) ) {
				colorPicker.value = hexInput.value;
			}
		} );
	}

	/* -----------------------------------------------------------------------
	 * Protocol Field Set Toggle (Add New IdP screen only)
	 * -------------------------------------------------------------------- */

	/**
	 * On the "Add New IdP" screen, page-idp-edit.php renders BOTH the SAML
	 * and OIDC field sets (each once, in its own <tbody>) so this can show
	 * whichever one matches the currently-selected protocol radio without a
	 * round trip. An existing IdP has no protocol radios at all — protocol
	 * is immutable there and only one field set is ever rendered server
	 * side — so this is a no-op on the edit screen; the guard clause below
	 * covers that rather than branching on a page identifier.
	 *
	 * Without JavaScript the OIDC <tbody> stays hidden via its plain HTML
	 * `hidden` attribute (not applied by this function), so a no-JS admin
	 * still sees a single, usable field set — the SAML one, matching the
	 * SAML radio's default checked state — rather than both at once with
	 * no way to choose.
	 */
	function initProtocolToggle() {
		var radios = document.querySelectorAll( 'input[name="protocol"]' );
		var panels = {
			saml: document.getElementById( 'oasso-protocol-fields-saml' ),
			oidc: document.getElementById( 'oasso-protocol-fields-oidc' )
		};

		if ( ! radios.length || ! panels.saml || ! panels.oidc ) {
			return;
		}

		function sync() {
			var selected = 'saml';
			radios.forEach( function ( radio ) {
				if ( radio.checked ) {
					selected = radio.value;
				}
			} );
			panels.saml.hidden = ( 'oidc' === selected );
			panels.oidc.hidden = ( 'oidc' !== selected );
		}

		radios.forEach( function ( radio ) {
			radio.addEventListener( 'change', sync );
		} );

		// Reflect whichever radio the browser restored on a back/forward
		// navigation (not necessarily the "checked" markup default).
		sync();
	}

	/* -----------------------------------------------------------------------
	 * Certificate Strategy — Grace Period Days row toggle
	 * -------------------------------------------------------------------- */

	function initCertStrategyToggle() {
		var strategySelect = document.getElementById( 'cert_rotation_strategy' );
		var graceDaysRow   = document.getElementById( 'oasso-cert-grace-days-row' );
		var pinCheckbox    = document.getElementById( 'idp_cert_pinned' );
		var pinWarning     = document.getElementById( 'oasso-pin-strategy-warning' );

		if ( ! strategySelect || ! graceDaysRow ) {
			return;
		}

		function toggleGraceDays() {
			graceDaysRow.style.display = ( strategySelect.value === 'grace_period' ) ? '' : 'none';
		}

		// Pinning disables unattended rotation server-side; surface that the
		// moment the admin creates the (otherwise silently ineffective) combo.
		function togglePinWarning() {
			if ( ! pinWarning ) {
				return;
			}
			var pinned    = !! ( pinCheckbox && pinCheckbox.checked );
			var unattended = ( 'auto_trust' === strategySelect.value || 'grace_period' === strategySelect.value );
			pinWarning.style.display = ( pinned && unattended ) ? '' : 'none';
		}

		strategySelect.addEventListener( 'change', toggleGraceDays );
		strategySelect.addEventListener( 'change', togglePinWarning );
		if ( pinCheckbox ) {
			pinCheckbox.addEventListener( 'change', togglePinWarning );
		}
		toggleGraceDays();
		togglePinWarning();
	}

	/* -----------------------------------------------------------------------
	 * Certificate Check Now — AJAX handler
	 * -------------------------------------------------------------------- */

	function initCertCheckNow() {
		var buttons = document.querySelectorAll( '.oasso-cert-check-now' );

		buttons.forEach( function ( btn ) {
			btn.addEventListener( 'click', function () {
				var slug  = btn.getAttribute( 'data-slug' ) || '';
				var nonce = btn.getAttribute( 'data-nonce' ) || '';
				var resultSpan = btn.parentElement.querySelector( '.oasso-cert-check-result' );

				if ( ! slug || ! nonce ) {
					return;
				}

				btn.disabled = true;
				if ( resultSpan ) {
					resultSpan.textContent = '';
					resultSpan.className   = 'oasso-cert-check-result';
				}

				var formData = new FormData();
				formData.append( 'action',   'oasso_check_cert' );
				formData.append( 'idp_slug', slug );
				formData.append( 'nonce',    nonce );

				fetch( window.ajaxurl || '/wp-admin/admin-ajax.php', {
					method:      'POST',
					body:        formData,
					credentials: 'same-origin'
				} )
					.then( function ( response ) {
						return response.json();
					} )
					.then( function ( data ) {
						btn.disabled = false;
						if ( resultSpan ) {
							resultSpan.textContent = data.data && data.data.message
								? data.data.message
								: ( data.success ? 'Done.' : 'Error.' );
							resultSpan.style.color = data.success ? '#00a32a' : '#d63638';
						}
					} )
					.catch( function () {
						btn.disabled = false;
						if ( resultSpan ) {
							resultSpan.textContent = 'Request failed.';
							resultSpan.style.color = '#d63638';
						}
					} );
			} );
		} );
	}

	/* -----------------------------------------------------------------------
	 * Attribute Mapping — Event Delegation
	 *
	 * Replaces per-element onclick/onchange handlers with delegated events.
	 * Data for add-row is expected in window.oassoAttrMapConfig (set by the
	 * view via wp_add_inline_script or small inline script).
	 * -------------------------------------------------------------------- */

	function initAttrMappingDelegation() {
		// Toggle custom attribute input when "Custom..." is selected.
		document.addEventListener( 'change', function ( e ) {
			if ( e.target.matches( '[data-action="toggle-custom-attr"]' ) || e.target.matches( '.oasso-attr-select' ) ) {
				var td     = e.target.closest( 'td' );
				var custom = td ? td.querySelector( '.oasso-custom-attr' ) : null;
				if ( ! custom ) { return; }
				if ( e.target.value === '__custom__' ) {
					custom.style.display   = '';
					custom.style.marginTop = '4px';
					custom.focus();
				} else {
					custom.style.display = 'none';
					custom.value = '';
				}
			}
		} );

		// Toggle meta key input visibility.
		document.addEventListener( 'change', function ( e ) {
			if ( e.target.matches( '[data-action="toggle-meta-key"]' ) || e.target.matches( '.oasso-wp-field-select' ) ) {
				var row       = e.target.closest( 'tr' );
				var metaInput = row ? row.querySelector( '.oasso-meta-key-input' ) : null;
				if ( ! metaInput ) { return; }
				if ( e.target.value === 'custom_meta' ) {
					metaInput.style.display = '';
				} else {
					metaInput.style.display = 'none';
					metaInput.value = '';
				}
			}
		} );

		// Remove row via delegated click.
		document.addEventListener( 'click', function ( e ) {
			if ( e.target.matches( '[data-action="remove-row"]' ) || e.target.matches( '.oasso-remove-row' ) ) {
				var row = e.target.closest( 'tr' );
				if ( row ) { row.remove(); }
			}
		} );

		// Sync plain text input to hidden value.
		document.addEventListener( 'input', function ( e ) {
			if ( e.target.matches( '[data-action="sync-hidden"]' ) || e.target.matches( '.oasso-custom-attr-only' ) ) {
				var hidden = e.target.previousElementSibling;
				if ( hidden && hidden.classList.contains( 'oasso-attr-value' ) ) {
					hidden.value = e.target.value;
				}
			}
		} );

		// Add row button — uses config from window.oassoAttrMapConfig.
		var addBtn = document.getElementById( 'oasso-add-row' );
		if ( addBtn ) {
			addBtn.addEventListener( 'click', function () {
				var cfg = window.oassoAttrMapConfig;
				if ( ! cfg ) { return; }

				var tbody = document.getElementById( 'oasso-mapping-rows' );
				if ( ! tbody ) { return; }

				var tr = document.createElement( 'tr' );
				tr.className = 'oasso-mapping-row';

				var attrCell;
				if ( cfg.hasKnown ) {
					attrCell =
						'<input type="hidden" name="oasso_rules[' + cfg.rowIndex + '][saml_attr]" class="oasso-attr-value" value="" />' +
						'<select class="oasso-attr-select" data-action="toggle-custom-attr">' +
						cfg.attrOptionsHtml +
						'</select>' +
						'<input type="text" class="regular-text oasso-custom-attr" value="" placeholder="' + cfg.i18n.enterAttr + '" style="display:none;" />';
				} else {
					attrCell =
						'<input type="hidden" name="oasso_rules[' + cfg.rowIndex + '][saml_attr]" class="oasso-attr-value" value="" />' +
						'<input type="text" class="regular-text oasso-custom-attr-only" value="" placeholder="' + cfg.i18n.attrPlaceholder + '" data-action="sync-hidden" />';
				}

				tr.innerHTML =
					'<td>' + attrCell + '</td>' +
					'<td><select name="oasso_rules[' + cfg.rowIndex + '][wp_field]" class="oasso-wp-field-select" data-action="toggle-meta-key">' + cfg.fieldOptionsHtml + '</select></td>' +
					'<td><input type="text" name="oasso_rules[' + cfg.rowIndex + '][meta_key]" class="regular-text oasso-meta-key-input" placeholder="' + cfg.i18n.metaPlaceholder + '" style="display:none;" /></td>' +
					'<td><button type="button" class="button oasso-remove-row" data-action="remove-row">' + cfg.i18n.remove + '</button></td>';

				tbody.appendChild( tr );
				cfg.rowIndex++;
			} );
		}

		// Form submit sync: update hidden saml_attr values from select/custom inputs.
		document.addEventListener( 'submit', function ( e ) {
			var form = e.target;
			if ( ! form || ! form.id ) { return; }
			if ( form.id !== 'oasso-attr-map-form' && form.id !== 'oasso-role-mapping-form' ) { return; }

			var rowSelector = form.id === 'oasso-role-mapping-form' ? '.oasso-rule-row' : '.oasso-mapping-row';
			var rows = form.querySelectorAll( rowSelector );
			rows.forEach( function ( row ) {
				var hidden = row.querySelector( '.oasso-attr-value' );
				var select = row.querySelector( '.oasso-attr-select' );
				var custom = row.querySelector( '.oasso-custom-attr' );
				var plain  = row.querySelector( '.oasso-custom-attr-only' );

				if ( select && custom && hidden ) {
					hidden.value = ( select.value === '__custom__' ) ? custom.value : select.value;
				} else if ( plain && hidden ) {
					hidden.value = plain.value;
				}
			} );
		} );

		// Role mapping add-rule — uses config from window.oassoRoleMapConfig.
		var addRuleBtn = document.getElementById( 'oasso-add-rule' );
		if ( addRuleBtn ) {
			addRuleBtn.addEventListener( 'click', function () {
				var cfg = window.oassoRoleMapConfig;
				if ( ! cfg ) { return; }

				var rulesBody = document.getElementById( 'oasso-rules-body' );
				if ( ! rulesBody ) { return; }

				var tr = document.createElement( 'tr' );
				tr.className = 'oasso-rule-row';
				var nextPriority = cfg.ruleIndex + 1;

				var attrCell;
				if ( cfg.hasKnown ) {
					attrCell =
						'<input type="hidden" name="oasso_rules[' + cfg.ruleIndex + '][saml_attr]" class="oasso-attr-value" value="" />' +
						'<select class="oasso-attr-select" data-action="toggle-custom-attr">' + cfg.attrOptionsHtml + '</select>' +
						'<input type="text" class="regular-text oasso-custom-attr" value="" placeholder="' + cfg.i18n.enterAttr + '" style="display:none;" />';
				} else {
					attrCell =
						'<input type="hidden" name="oasso_rules[' + cfg.ruleIndex + '][saml_attr]" class="oasso-attr-value" value="" />' +
						'<input type="text" class="regular-text oasso-custom-attr-only" value="" placeholder="' + cfg.i18n.attrPlaceholder + '" data-action="sync-hidden" />';
				}

				tr.innerHTML =
					'<td><input type="number" name="oasso_rules[' + cfg.ruleIndex + '][priority]" value="' + nextPriority + '" min="1" step="1" class="small-text"></td>' +
					'<td>' + attrCell + '</td>' +
					'<td><select name="oasso_rules[' + cfg.ruleIndex + '][match_type]">' +
						'<option value="exact">' + cfg.i18n.exact + '</option>' +
						'<option value="contains">' + cfg.i18n.contains + '</option>' +
						'<option value="regex">' + cfg.i18n.regex + '</option>' +
					'</select></td>' +
					'<td><input type="text" name="oasso_rules[' + cfg.ruleIndex + '][match_value]" value="" class="regular-text" placeholder="' + cfg.i18n.matchValue + '"></td>' +
					'<td><select name="oasso_rules[' + cfg.ruleIndex + '][wp_role]">' + cfg.roleOptionsHtml + '</select></td>' +
					'<td><button type="button" class="button oasso-remove-rule" aria-label="' + cfg.i18n.removeRule + '">&times;</button></td>';

				rulesBody.appendChild( tr );
				cfg.ruleIndex++;
			} );
		}
	}

	/* -----------------------------------------------------------------------
	 * A3: Batched Media Relocate/Restore
	 *
	 * Each button drives the same client loop against its AJAX action: fire
	 * a batch, show progress, and — as long as the server made progress —
	 * fire the next one. A network error or reload just means clicking the
	 * button again (the server-side work selection makes retries safe).
	 * -------------------------------------------------------------------- */

	// Final-review finding E2: look up a localized string with a literal
	// fallback, so a missing/stale oassoAdmin.i18n (cache issue, load order)
	// degrades to plain English instead of showing "undefined".
	function oassoI18n( key, fallback ) {
		return ( window.oassoAdmin && oassoAdmin.i18n && oassoAdmin.i18n[ key ] ) || fallback;
	}

	function initMediaBatch() {
		oassoMediaBatch( 'oasso-media-relocate-pending', 'oasso_media_relocate_batch' );
		oassoMediaBatch( 'oasso-media-restore-all', 'oasso_media_restore_batch' );
		oassoMediaBatch( 'oasso-media-restore-unprotected', 'oasso_media_restore_batch' );
	}

	function oassoMediaBatch( buttonId, action ) {
		var btn = document.getElementById( buttonId );
		if ( ! btn ) {
			return;
		}
		btn.addEventListener( 'click', function () {
			if ( 'oasso-media-restore-all' === buttonId ) {
				var confirmMsg = oassoI18n( 'restoreAllConfirm',
					'Restore ALL relocated media to their public locations? Protected files will be downloadable by anyone with the direct URL.' );
				if ( ! window.confirm( confirmMsg ) ) {
					return;
				}
			}
			var box = document.getElementById( 'oasso-media-batch-progress' );
			var bar = box.querySelector( 'progress' );
			var msg = box.querySelector( '.oasso-batch-status' );
			var failures = [];
			var initialRemaining = null;
			box.hidden = false;
			btn.disabled = true;

			function step() {
				var params = { action: action, _wpnonce: btn.dataset.nonce };
				if ( btn.dataset.scope ) {
					params.scope = btn.dataset.scope;
				}
				var body = new URLSearchParams( params );
				fetch( window.ajaxurl || '/wp-admin/admin-ajax.php', { method: 'POST', credentials: 'same-origin', body: body } )
					.then( function ( r ) { return r.json(); } )
					.then( function ( json ) {
						if ( ! json.success ) {
							msg.textContent = ( json.data && json.data.message ) || 'Error';
							btn.disabled = false;
							return;
						}
						var d = json.data;
						failures = failures.concat( d.failed || [] );
						if ( null === initialRemaining ) {
							initialRemaining = d.remaining + d.processed;
						}
						bar.value = initialRemaining > 0 ? Math.round( 100 * ( initialRemaining - d.remaining ) / initialRemaining ) : 100;
						msg.textContent = d.remaining + oassoI18n( 'remaining', ' remaining' ) + ( failures.length ? ', ' + failures.length + ' failed' : '' );
						if ( d.remaining > 0 && d.processed > 0 ) {
							step(); // Keep going while the server makes progress.
						} else {
							btn.disabled = false;
							var failedMsg = failures.length
								? oassoI18n( 'failedCount', '%d file(s) failed — see the audit log. ' ).replace( '%d', failures.length )
								: '';
							msg.textContent = ( 0 === d.remaining ? oassoI18n( 'done', 'Done. ' ) : oassoI18n( 'stopped', 'Stopped. ' ) )
								+ failedMsg
								+ oassoI18n( 'purgeCacheNotice', 'Remember to purge your page cache / CDN.' );
						}
					} )
					.catch( function () {
						msg.textContent = oassoI18n( 'networkError', 'Network error — click the button to resume.' );
						btn.disabled = false;
					} );
			}
			step();
		} );
	}

	/* -----------------------------------------------------------------------
	 * Final-review finding B3: single-shot health-action buttons (orphan-dir
	 * sweep, source-residue cleanup). Unlike the batch loop above these are
	 * one POST and done — no progress bar, just a status line update.
	 * -------------------------------------------------------------------- */

	function initMediaHealthActions() {
		oassoMediaHealthAction( 'oasso-media-sweep', 'oasso_media_sweep', function ( d ) {
			return oassoI18n( 'orphansSwept', '%d orphan director(y/ies) removed.' ).replace( '%d', d.swept );
		} );
		oassoMediaHealthAction( 'oasso-media-residue-cleanup', 'oasso_media_residue_cleanup', function ( d ) {
			return oassoI18n( 'residueCleaned', '%d file(s) had their public copy removed.' ).replace( '%d', d.cleaned );
		} );
	}

	function oassoMediaHealthAction( buttonId, action, formatMessage ) {
		var btn = document.getElementById( buttonId );
		if ( ! btn ) {
			return;
		}
		var status = document.getElementById( 'oasso-media-health-status' );
		btn.addEventListener( 'click', function () {
			btn.disabled = true;
			var body = new URLSearchParams( { action: action, _wpnonce: btn.dataset.nonce } );
			fetch( window.ajaxurl || '/wp-admin/admin-ajax.php', { method: 'POST', credentials: 'same-origin', body: body } )
				.then( function ( r ) { return r.json(); } )
				.then( function ( json ) {
					btn.disabled = false;
					if ( ! status ) {
						return;
					}
					status.textContent = json.success
						? formatMessage( json.data )
						: ( ( json.data && json.data.message ) || 'Error' );
				} )
				.catch( function () {
					btn.disabled = false;
					if ( status ) {
						status.textContent = oassoI18n( 'networkError', 'Network error — click the button to resume.' );
					}
				} );
		} );
	}

	/* -----------------------------------------------------------------------
	 * Boot
	 * -------------------------------------------------------------------- */

	if ( document.readyState === 'loading' ) {
		document.addEventListener( 'DOMContentLoaded', init );
	} else {
		init();
	}

} )();
