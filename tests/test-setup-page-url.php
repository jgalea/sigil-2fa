<?php

declare( strict_types=1 );

use Sigil\Enrolment;
use Sigil\Enforcement;

/**
 * The setup screen sits under Users for anyone who can list users and under
 * Profile for everyone else. WordPress only finds the page title for the
 * parent it was registered under, so a link to the other one renders the screen
 * with a null title, which is a deprecation notice on PHP 8.1 and later.
 */
class Test_Setup_Page_Url extends WP_UnitTestCase {

	public function test_an_editor_is_sent_to_the_profile_parent(): void {
		$user = (int) self::factory()->user->create( array( 'role' => 'editor' ) );
		wp_set_current_user( $user );

		$this->assertSame( admin_url( 'profile.php?page=sigil-2fa-setup' ), Enrolment::page_url() );
		$this->assertSame( admin_url( 'profile.php?page=sigil-2fa-setup' ), Enforcement::setup_url() );
	}

	public function test_an_administrator_keeps_the_users_parent(): void {
		$user = (int) self::factory()->user->create( array( 'role' => 'administrator' ) );
		if ( is_multisite() ) {
			grant_super_admin( $user );
		}
		wp_set_current_user( $user );

		$this->assertSame( admin_url( 'users.php?page=sigil-2fa-setup' ), Enrolment::page_url() );
	}

	public function test_a_link_for_another_user_follows_that_users_role(): void {
		$editor = (int) self::factory()->user->create( array( 'role' => 'editor' ) );
		wp_set_current_user( 0 );

		$this->assertSame( admin_url( 'profile.php?page=sigil-2fa-setup' ), Enrolment::page_url( $editor ) );
	}
}
