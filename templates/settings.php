<?php
/**
 * Settings page template. Variables: $policy, $roles, $updated, $locked_out.
 *
 * @var array  $policy
 * @var array  $roles
 * @var bool   $updated
 * @var bool   $locked_out
 */

declare( strict_types=1 );

defined( 'ABSPATH' ) || exit;

// This template is require()d from inside a method, so the variables below are
// function-scoped, not globals. The PrefixAllGlobals sniff cannot see the
// including scope and reports them as unprefixed globals.
// phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound

if ( ! isset( $policy ) || ! is_array( $policy ) ) {
	$policy = \Sigil\Policy::get();
}
if ( ! isset( $roles ) || ! is_array( $roles ) ) {
	$roles = array();
}
$updated    = ! empty( $updated );
$locked_out = ! empty( $locked_out );
$bad_cap    = isset( $bad_cap ) ? (string) $bad_cap : '';
$needs_step_up = ! empty( $needs_step_up );
$confirmed     = ! empty( $confirmed );
$step_up_error = isset( $step_up_error ) ? (string) $step_up_error : '';
?>
<div class="wrap">
	<h1><?php echo esc_html__( 'Sigil', 'sigil-2fa' ); ?></h1>

	<?php if ( $updated ) : ?>
		<div class="notice notice-success is-dismissible"><p><?php echo esc_html__( 'Settings saved.', 'sigil-2fa' ); ?></p></div>
	<?php endif; ?>

	<?php if ( $confirmed ) : ?>
		<div class="notice notice-success is-dismissible"><p><?php echo esc_html__( 'Confirmed. Save the settings again to apply your changes.', 'sigil-2fa' ); ?></p></div>
	<?php endif; ?>

	<?php if ( '' !== $step_up_error ) : ?>
		<div class="notice notice-error"><p><?php echo esc_html( $step_up_error ); ?></p></div>
	<?php endif; ?>

	<?php if ( $needs_step_up ) : ?>
		<div class="notice notice-warning" style="padding:12px 16px;max-width:720px;">
			<p><?php echo esc_html__( 'Nothing was saved. Loosening these settings needs a quick confirmation that it is you.', 'sigil-2fa' ); ?></p>
			<?php \Sigil\Enrolment::instance()->render_step_up_form( get_current_user_id(), '', array( 'sigil_settings' => '1' ) ); ?>
		</div>
	<?php endif; ?>

	<?php if ( '' !== $bad_cap ) : ?>
		<div class="notice notice-error"><p>
			<?php
			echo esc_html(
				sprintf(
					/* translators: %s: the capability that was typed */
					__( 'Nothing was saved. "%s" is not a capability any role on this site has, so it would cover nobody.', 'sigil-2fa' ),
					$bad_cap
				)
			);
			?>
		</p></div>
	<?php endif; ?>

	<?php if ( $locked_out ) : ?>
		<div class="notice notice-error"><p>
			<?php echo esc_html( \Sigil\Policy::lockout_message() ); ?>
			<a href="<?php echo esc_url( admin_url( 'users.php?page=' . \Sigil\Enrolment::PAGE_SLUG ) ); ?>"><?php echo esc_html__( 'Set up two-factor authentication', 'sigil-2fa' ); ?></a>
		</p></div>
	<?php endif; ?>

	<?php if ( \Sigil\Network::is_network() ) : ?>
		<div class="notice notice-info" style="padding:12px 16px;max-width:720px;">
			<p style="margin:0;">
				<?php
				echo esc_html__(
					'This policy applies to every site on the network. Accounts are network-wide, so a passkey or authenticator enrolled on one site works on all of them, and only Network Admins can reset another account.',
					'sigil-2fa'
				);
				?>
			</p>
		</div>
	<?php endif; ?>

	<div class="notice notice-info" style="padding:12px 16px;max-width:720px;">
		<p style="margin:0 0 8px;">
			<strong><?php echo esc_html__( 'What 2FA protects', 'sigil-2fa' ); ?></strong>
		</p>
		<p style="margin:0;">
			<?php
			echo esc_html__(
				'Sigil protects interactive logins (the normal WordPress login form and the challenge that follows). It does not apply to application passwords. REST API and XML-RPC requests authenticated with an application password bypass two-factor authentication entirely. If a role should not use that hole, disable application passwords for that role below.',
				'sigil-2fa'
			);
			?>
		</p>
	</div>

	<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
		<input type="hidden" name="action" value="sigil_save_settings" />
		<?php wp_nonce_field( 'sigil_save_settings' ); ?>

		<table class="form-table" role="presentation">
			<tr>
				<th scope="row"><?php echo esc_html__( 'Enforcement', 'sigil-2fa' ); ?></th>
				<td>
					<label>
						<input type="checkbox" name="sigil_policy[enabled]" value="1" <?php checked( ! empty( $policy['enabled'] ) ); ?> />
						<?php echo esc_html__( 'Require two-factor authentication for selected roles', 'sigil-2fa' ); ?>
					</label>
				</td>
			</tr>

			<tr>
				<th scope="row"><?php echo esc_html__( 'Roles that must enrol', 'sigil-2fa' ); ?></th>
				<td>
					<?php if ( array() === $roles ) : ?>
						<p class="description"><?php echo esc_html__( 'No roles found.', 'sigil-2fa' ); ?></p>
					<?php else : ?>
						<fieldset id="sigil-role-list">
							<label style="display:block;margin-bottom:4px;">
								<input type="checkbox" id="sigil-enforce-all" name="sigil_policy[enforce_all]" value="1" <?php checked( ! empty( $policy['enforce_all'] ) ); ?> />
								<strong><?php echo esc_html__( 'All users', 'sigil-2fa' ); ?></strong>
							</label>
							<p class="description" style="margin:0 0 8px 24px;"><?php echo esc_html__( 'Includes roles added later, such as by WooCommerce or an SEO plugin. Application passwords are controlled separately, per role, under Disable application passwords.', 'sigil-2fa' ); ?></p>
							<?php foreach ( $roles as $role_slug => $role_obj ) : ?>
								<?php
								$role_slug  = (string) $role_slug;
								$role_label = is_array( $role_obj ) && isset( $role_obj['name'] ) ? translate_user_role( $role_obj['name'] ) : $role_slug;
								$checked    = ! empty( $policy['roles'][ $role_slug ] );
								?>
								<label style="display:block;margin-bottom:4px;">
									<input type="checkbox" name="sigil_policy[roles][<?php echo esc_attr( $role_slug ); ?>]" value="1" <?php checked( $checked ); ?> />
									<?php echo esc_html( $role_label ); ?>
								</label>
							<?php endforeach; ?>
						</fieldset>
					<?php endif; ?>
				</td>
			</tr>

			<tr>
				<th scope="row">
					<label for="sigil-min-capability"><?php echo esc_html__( 'Minimum capability', 'sigil-2fa' ); ?></label>
				</th>
				<td>
					<input type="text" class="regular-text" id="sigil-min-capability" name="sigil_policy[min_capability]" value="<?php echo esc_attr( (string) $policy['min_capability'] ); ?>" list="sigil-capabilities" autocomplete="off" />
					<datalist id="sigil-capabilities">
						<?php foreach ( array( 'manage_options', 'edit_others_posts', 'publish_posts', 'edit_posts', 'manage_woocommerce' ) as $sigil_cap ) : ?>
							<option value="<?php echo esc_attr( $sigil_cap ); ?>"></option>
						<?php endforeach; ?>
					</datalist>
					<p class="description">
						<?php echo esc_html__( 'Optional. Any user with this capability is covered regardless of role. Roles and capability are combined with OR.', 'sigil-2fa' ); ?>
					</p>
				</td>
			</tr>

			<tr>
				<th scope="row">
					<label for="sigil-grace-days"><?php echo esc_html__( 'Grace period (days)', 'sigil-2fa' ); ?></label>
				</th>
				<td>
					<input type="number" min="0" step="1" id="sigil-grace-days" name="sigil_policy[grace_days]" value="<?php echo esc_attr( (string) (int) $policy['grace_days'] ); ?>" class="small-text" />
					<p class="description">
						<?php echo esc_html__( 'Days after first coverage before enrolment is forced. Zero means enrol on next login.', 'sigil-2fa' ); ?>
					</p>
				</td>
			</tr>

			<tr>
				<th scope="row"><?php echo esc_html__( 'Passwordless sign-in', 'sigil-2fa' ); ?></th>
				<td>
					<label>
						<input type="checkbox" name="sigil_policy[passwordless]" value="1" <?php checked( ! empty( $policy['passwordless'] ) ); ?> />
						<?php echo esc_html__( 'Let anyone with a passkey sign in with it alone, without a password', 'sigil-2fa' ); ?>
					</label>
					<p class="description">
						<?php echo esc_html__( 'The passkey must verify the person with a PIN or biometric, so it counts as two-factor authentication on its own. Needs PHP 8.0 or later.', 'sigil-2fa' ); ?>
					</p>
				</td>
			</tr>

			<tr>
				<th scope="row"><?php echo esc_html__( 'Limit password attempts', 'sigil-2fa' ); ?></th>
				<td>
					<label>
						<input type="checkbox" name="sigil_policy[limit_passwords]" value="1" <?php checked( ! empty( $policy['limit_passwords'] ) ); ?> />
						<?php echo esc_html__( 'Pause password sign-in for an account or address after repeated wrong passwords', 'sigil-2fa' ); ?>
					</label>
					<?php $sigil_limits = \Sigil\Password_Limit::sanitize_limits( $policy['password_limits'] ?? array() ); ?>
					<fieldset style="margin-top:8px;">
						<legend class="screen-reader-text"><?php echo esc_html__( 'Password attempt limits', 'sigil-2fa' ); ?></legend>
						<p>
							<label for="sigil-limit-attempts"><?php echo esc_html__( 'Pause an account after', 'sigil-2fa' ); ?></label>
							<input type="number" min="1" max="100" step="1" id="sigil-limit-attempts" name="sigil_policy[password_limits][attempts]" value="<?php echo esc_attr( (string) $sigil_limits['attempts'] ); ?>" class="small-text" />
							<?php echo esc_html__( 'wrong passwords', 'sigil-2fa' ); ?>
						</p>
						<p>
							<label for="sigil-limit-window"><?php echo esc_html__( 'First pause lasts', 'sigil-2fa' ); ?></label>
							<input type="number" min="1" max="1440" step="1" id="sigil-limit-window" name="sigil_policy[password_limits][window_minutes]" value="<?php echo esc_attr( (string) max( 1, (int) round( $sigil_limits['window'] / MINUTE_IN_SECONDS ) ) ); ?>" class="small-text" />
							<?php echo esc_html__( 'minutes', 'sigil-2fa' ); ?>
						</p>
						<p>
							<label for="sigil-limit-max"><?php echo esc_html__( 'Longest pause', 'sigil-2fa' ); ?></label>
							<input type="number" min="1" max="10080" step="1" id="sigil-limit-max" name="sigil_policy[password_limits][max_lockout_minutes]" value="<?php echo esc_attr( (string) max( 1, (int) round( $sigil_limits['max_lockout'] / MINUTE_IN_SECONDS ) ) ); ?>" class="small-text" />
							<?php echo esc_html__( 'minutes', 'sigil-2fa' ); ?>
						</p>
						<p>
							<label for="sigil-limit-ip"><?php echo esc_html__( 'Pause an IP address after', 'sigil-2fa' ); ?></label>
							<input type="number" min="1" max="10000" step="1" id="sigil-limit-ip" name="sigil_policy[password_limits][ip_attempts]" value="<?php echo esc_attr( (string) $sigil_limits['ip_attempts'] ); ?>" class="small-text" />
							<?php echo esc_html__( 'wrong passwords, across all accounts', 'sigil-2fa' ); ?>
						</p>
					</fieldset>
					<p class="description">
						<?php echo esc_html__( 'Each pause on the same day lasts twice as long as the one before, up to the longest pause. Offices, schools and mobile networks put many people behind one IP address, so keep the address limit well above the account limit. Signing in with a passkey still works during a pause. Turn this off if another plugin or your host already limits login attempts.', 'sigil-2fa' ); ?>
					</p>
					<?php if ( has_filter( 'sigil_password_limits' ) ) : ?>
						<p class="description">
							<?php
							/* translators: %s: filter name */
							echo esc_html( sprintf( __( 'Code on this site changes these numbers through the %s filter, which takes priority over what is saved here.', 'sigil-2fa' ), 'sigil_password_limits' ) );
							?>
						</p>
					<?php endif; ?>
				</td>
			</tr>

			<tr>
				<th scope="row"><?php echo esc_html__( 'Disable application passwords', 'sigil-2fa' ); ?></th>
				<td>
					<?php if ( array() === $roles ) : ?>
						<p class="description"><?php echo esc_html__( 'No roles found.', 'sigil-2fa' ); ?></p>
					<?php else : ?>
						<fieldset>
							<?php foreach ( $roles as $role_slug => $role_obj ) : ?>
								<?php
								$role_slug  = (string) $role_slug;
								$role_label = is_array( $role_obj ) && isset( $role_obj['name'] ) ? translate_user_role( $role_obj['name'] ) : $role_slug;
								$checked    = ! empty( $policy['block_app_passwords'][ $role_slug ] );
								?>
								<label style="display:block;margin-bottom:4px;">
									<input type="checkbox" name="sigil_policy[block_app_passwords][<?php echo esc_attr( $role_slug ); ?>]" value="1" <?php checked( $checked ); ?> />
									<?php echo esc_html( $role_label ); ?>
								</label>
							<?php endforeach; ?>
						</fieldset>
						<p class="description">
							<?php echo esc_html__( 'Blocks creating and using application passwords for the selected roles. Use this when interactive 2FA alone is not enough for that role.', 'sigil-2fa' ); ?>
						</p>
					<?php endif; ?>
				</td>
			</tr>

			<tr>
				<th scope="row"><?php echo esc_html__( 'Remember this device', 'sigil-2fa' ); ?></th>
				<td>
					<label>
						<input type="checkbox" name="sigil_trusted_enabled" value="1" <?php checked( (bool) \Sigil\Network::get_option( \Sigil\Trusted_Devices::OPTION_ENABLED, 1 ) ); ?> />
						<?php echo esc_html__( 'Let people skip the second step on a device they trust', 'sigil-2fa' ); ?>
					</label>
					<p>
						<label for="sigil-trusted-days"><?php echo esc_html__( 'Trusted for', 'sigil-2fa' ); ?></label>
						<input type="number" min="1" max="365" step="1" id="sigil-trusted-days" name="sigil_trusted_days" value="<?php echo esc_attr( (string) \Sigil\Trusted_Devices::trust_days() ); ?>" class="small-text" />
						<?php echo esc_html__( 'days', 'sigil-2fa' ); ?>
					</p>
					<?php if ( array() !== $roles ) : ?>
						<fieldset>
							<legend class="screen-reader-text"><?php echo esc_html__( 'Roles that may trust a device', 'sigil-2fa' ); ?></legend>
							<p class="description"><?php echo esc_html__( 'Roles that may trust a device. Leave all unticked to allow every role.', 'sigil-2fa' ); ?></p>
							<?php $trusted_roles = (array) \Sigil\Network::get_option( \Sigil\Trusted_Devices::OPTION_ROLES, array() ); ?>
							<?php foreach ( $roles as $role_slug => $role_obj ) : ?>
								<?php
								$role_slug  = (string) $role_slug;
								$role_label = is_array( $role_obj ) && isset( $role_obj['name'] ) ? translate_user_role( $role_obj['name'] ) : $role_slug;
								?>
								<label style="display:block;margin-bottom:4px;">
									<input type="checkbox" name="sigil_trusted_roles[<?php echo esc_attr( $role_slug ); ?>]" value="1" <?php checked( ! empty( $trusted_roles[ $role_slug ] ) ); ?> />
									<?php echo esc_html( $role_label ); ?>
								</label>
							<?php endforeach; ?>
						</fieldset>
					<?php endif; ?>
					<p class="description">
						<?php echo esc_html__( 'Trust ends when someone changes their password or their methods.', 'sigil-2fa' ); ?>
					</p>
					<p>
						<label>
							<input type="checkbox" name="sigil_revoke_trusted" value="1" />
							<?php
							echo esc_html(
								sprintf(
									/* translators: %d: number of accounts that currently have trusted devices */
									_n( 'Forget the trusted devices of every user (%d account has some)', 'Forget the trusted devices of every user (%d accounts have some)', \Sigil\Trusted_Devices::accounts_with_devices(), 'sigil-2fa' ),
									\Sigil\Trusted_Devices::accounts_with_devices()
								)
							);
							?>
						</label>
					</p>
				</td>
			</tr>

			<tr>
				<th scope="row"><?php echo esc_html__( 'Accounts with nothing set up', 'sigil-2fa' ); ?></th>
				<td>
					<label>
						<input type="checkbox" name="sigil_zero_setup" value="1" <?php checked( \Sigil\Zero_Setup::is_enabled() ); ?> />
						<?php echo esc_html__( 'Use email codes for accounts with nothing set up', 'sigil-2fa' ); ?>
					</label>
					<p class="description">
						<?php echo esc_html__( 'Counts an account\'s own email address as a second factor, so a required policy never meets a wall. It is the weakest method and sorts last: anyone with a passkey or an authenticator is still challenged with that.', 'sigil-2fa' ); ?>
					</p>
				</td>
			</tr>
		</table>

		<p class="description">
			<?php echo esc_html__( 'Authenticator secrets are encrypted with a key derived from your WordPress salts. Define SIGIL_KEY in wp-config.php to keep them readable when the salts are rotated.', 'sigil-2fa' ); ?>
		</p>

		<?php submit_button( __( 'Save settings', 'sigil-2fa' ) ); ?>
	</form>

	<?php
	/**
	 * Fires at the end of the Sigil settings screen. Extension point for
	 * add-ons (Pro license entry, branding, method rules).
	 */
	do_action( 'sigil_settings_after' );
	?>
</div>
