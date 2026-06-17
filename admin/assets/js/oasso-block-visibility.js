/**
 * Open Access SSO — Block Visibility Editor Panel
 *
 * Adds per-block visibility controls to the Gutenberg sidebar. Editors can
 * restrict any block to specific WordPress roles, require SSO login, and
 * choose what happens when a block is hidden (remove entirely or show a
 * placeholder message).
 *
 * Uses wp.element.createElement (aliased as `el`) — no JSX, no build step
 * required.
 *
 * @package OpenAccessSSO
 * @since   1.2.0
 */

( function () {
	'use strict';

	var el                   = wp.element.createElement;
	var addFilter            = wp.hooks.addFilter;
	var createHigherOrderComponent = wp.compose.createHigherOrderComponent;
	var Fragment             = wp.element.Fragment;
	var InspectorControls    = wp.blockEditor.InspectorControls;
	var PanelBody            = wp.components.PanelBody;
	var CheckboxControl      = wp.components.CheckboxControl;
	var ToggleControl        = wp.components.ToggleControl;
	var RadioControl         = wp.components.RadioControl;
	var TextControl          = wp.components.TextControl;

	var roles = ( window.oassoBlockVisibility && window.oassoBlockVisibility.roles )
		? window.oassoBlockVisibility.roles
		: [];

	// -------------------------------------------------------------------------
	// 1. Register the oasVisibility attribute on every block type.
	// -------------------------------------------------------------------------

	/**
	 * Inject the oasVisibility attribute into every block's attribute schema.
	 *
	 * This is the lowest-level hook: it runs once per block type registration
	 * and adds a single object attribute that stores all visibility settings.
	 *
	 * @param {Object} settings - The block type settings object.
	 * @param {string} name     - The block type name (e.g. 'core/paragraph').
	 * @return {Object} The modified settings object with oasVisibility added.
	 */
	function addVisibilityAttribute( settings, name ) {
		if ( ! settings.attributes ) {
			settings.attributes = {};
		}

		settings.attributes.oasVisibility = {
			type:    'object',
			default: {
				roles:         [],
				requireSSO:    false,
				whenHidden:    'remove',
				hiddenMessage: '',
			},
		};

		return settings;
	}

	addFilter(
		'blocks.registerBlockType',
		'open-access-sso/block-visibility-attribute',
		addVisibilityAttribute
	);

	// -------------------------------------------------------------------------
	// 2. Add the Visibility sidebar panel via the BlockEdit HOC.
	// -------------------------------------------------------------------------

	/**
	 * Higher-order component that wraps BlockEdit to inject the Visibility panel.
	 *
	 * Renders an InspectorControls panel with:
	 *   - A checkbox per WordPress role
	 *   - A toggle for "Require SSO login"
	 *   - A radio for "When hidden" (remove / show message)
	 *   - A text field for the hidden message (only when 'message' is selected)
	 *
	 * @param {Function} BlockEdit - The original BlockEdit component.
	 * @return {Function} A new component with the Visibility panel added.
	 */
	var withVisibilityControls = createHigherOrderComponent( function ( BlockEdit ) {
		return function ( props ) {
			var visibility     = props.attributes.oasVisibility || {};
			var selectedRoles  = visibility.roles         || [];
			var requireSSO     = visibility.requireSSO    || false;
			var whenHidden     = visibility.whenHidden    || 'remove';
			var hiddenMessage  = visibility.hiddenMessage || '';

			/**
			 * Merge a partial update into the oasVisibility attribute.
			 *
			 * @param {Object} partial - Key/value pairs to merge.
			 */
			function updateVisibility( partial ) {
				props.setAttributes( {
					oasVisibility: Object.assign( {}, visibility, partial ),
				} );
			}

			/**
			 * Toggle a single role in the selected roles array.
			 *
			 * @param {string}  roleSlug - The role slug to add or remove.
			 * @param {boolean} checked  - True to add, false to remove.
			 */
			function onRoleToggle( roleSlug, checked ) {
				var updatedRoles;
				if ( checked ) {
					updatedRoles = selectedRoles.concat( [ roleSlug ] );
				} else {
					updatedRoles = selectedRoles.filter( function ( r ) {
						return r !== roleSlug;
					} );
				}
				updateVisibility( { roles: updatedRoles } );
			}

			// Build the role checkboxes.
			var roleCheckboxes = roles.map( function ( role ) {
				return el( CheckboxControl, {
					key:      role.slug,
					label:    role.name,
					checked:  selectedRoles.indexOf( role.slug ) !== -1,
					onChange: function ( checked ) {
						onRoleToggle( role.slug, checked );
					},
				} );
			} );

			// "When hidden" radio options.
			var whenHiddenOptions = [
				{ label: 'Remove block entirely',   value: 'remove'  },
				{ label: 'Show a message instead',  value: 'message' },
			];

			// Conditionally render the hidden-message text field.
			var messageField = ( 'message' === whenHidden )
				? el( TextControl, {
					label:    'Hidden message',
					value:    hiddenMessage,
					onChange: function ( value ) {
						updateVisibility( { hiddenMessage: value } );
					},
					help: 'Shown to users who do not meet the visibility requirements.',
				} )
				: null;

			var panel = el(
				InspectorControls,
				null,
				el(
					PanelBody,
					{
						title:       'Visibility',
						initialOpen: false,
						icon:        'lock',
					},
					el( 'p', { style: { marginTop: 0 } }, 'Restrict this block to specific roles or SSO users.' ),
					el( 'fieldset', null,
						el( 'legend', { style: { fontWeight: 600, marginBottom: 4 } }, 'Allowed roles' ),
						el( 'p', { style: { color: '#757575', marginTop: 0 } }, 'Leave all unchecked to allow any logged-in user.' ),
						roleCheckboxes
					),
					el( ToggleControl, {
						label:    'Require SSO login',
						help:     'Block is hidden for users who did not authenticate via SAML SSO.',
						checked:  requireSSO,
						onChange: function ( value ) {
							updateVisibility( { requireSSO: value } );
						},
					} ),
					el( RadioControl, {
						label:     'When hidden',
						selected:  whenHidden,
						options:   whenHiddenOptions,
						onChange:  function ( value ) {
							updateVisibility( { whenHidden: value } );
						},
					} ),
					messageField
				)
			);

			return el( Fragment, null, el( BlockEdit, props ), panel );
		};
	}, 'withVisibilityControls' );

	addFilter(
		'editor.BlockEdit',
		'open-access-sso/block-visibility-controls',
		withVisibilityControls
	);

	// -------------------------------------------------------------------------
	// 3. Add editor indicator class to blocks with restrictions set.
	// -------------------------------------------------------------------------

	/**
	 * Higher-order component that adds the has-oasso-visibility CSS class to
	 * any block that has at least one visibility restriction configured.
	 *
	 * The dashed outline provides a subtle visual cue in the editor that the
	 * block has restricted visibility without obscuring its content.
	 *
	 * @param {Function} BlockListBlock - The original BlockListBlock component.
	 * @return {Function} A new component that may add the indicator class.
	 */
	var withVisibilityIndicator = createHigherOrderComponent( function ( BlockListBlock ) {
		return function ( props ) {
			var visibility    = props.attributes.oasVisibility || {};
			var hasRoles      = Array.isArray( visibility.roles ) && visibility.roles.length > 0;
			var hasSSO        = !! visibility.requireSSO;
			var hasRestricted = hasRoles || hasSSO;

			var className = props.className || '';

			if ( hasRestricted && className.indexOf( 'has-oasso-visibility' ) === -1 ) {
				className = ( className + ' has-oasso-visibility' ).trim();
			}

			return el( BlockListBlock, Object.assign( {}, props, { className: className } ) );
		};
	}, 'withVisibilityIndicator' );

	addFilter(
		'editor.BlockListBlock',
		'open-access-sso/block-visibility-indicator',
		withVisibilityIndicator
	);

}() );
