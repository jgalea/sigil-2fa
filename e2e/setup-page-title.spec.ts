import { execFileSync } from 'node:child_process';
import { test, expect } from '@playwright/test';
import { resetTwoFactor, login } from './helpers';

function wp(...args: string[]): string {
	return execFileSync('npx', ['@wordpress/env', 'run', 'cli', 'wp', ...args], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();
}

const EDITOR = 'sigil_e2e_editor';

test.beforeAll(() => {
	try {
		wp('user', 'get', EDITOR, '--field=ID');
	} catch {
		wp('user', 'create', EDITOR, `${EDITOR}@example.com`, '--role=editor', '--user_pass=password');
	}
});

test.beforeEach(() => resetTwoFactor(EDITOR));

// The screen is registered under Profile for anyone who can't list users. A
// link to the Users parent rendered it with no page title, and PHP 8.1+ prints
// a strip_tags() deprecation at the top of the screen.
for (const path of ['/wp-admin/profile.php?page=sigil-2fa-setup', '/wp-admin/users.php?page=sigil-2fa-setup']) {
	test(`an editor opens the setup screen from ${path} without a PHP notice`, async ({ page }) => {
		await login(page, EDITOR);
		await page.goto(path);

		await expect(page.locator('h1')).toContainText('Two-Factor Authentication');
		const text = await page.locator('body').innerText();
		expect(text).not.toMatch(/Deprecated:|Warning:|Notice:|Fatal error:/);
		await expect(page).toHaveURL(/profile\.php\?page=sigil-2fa-setup/);
	});
}
