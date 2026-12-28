import AxeBuilder from '@axe-core/playwright';
import { expect, test } from 'playwright/test';

const tags = ['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa'];

async function assertNoAxeViolations(page, label) {
  const results = await new AxeBuilder({ page }).withTags(tags).analyze();
  expect(results.violations, `${label}: ${JSON.stringify(results.violations, null, 2)}`).toEqual([]);
}

test('a stale setup screen rechecks server state before authentication', async ({ page }) => {
  await page.setViewportSize({width: 390, height: 844});
  let setupChecks = 0;
  await page.route('**/api/setup', async route => {
    if (route.request().method() === 'GET' && setupChecks++ === 0) {
      await route.fulfill({json: {setup: false}});
      return;
    }
    await route.continue();
  });

  await page.goto('/ui/');
  await expect(page.getByRole('heading', { name: 'Create administrator' })).toBeVisible();
  await page.getByLabel('Email').fill('accessibility@example.test');
  await page.getByLabel('Password').fill('Accessibility-Test-Password-123!');
  await page.getByRole('button', { name: 'Create administrator' }).click();
  await expect(page.getByRole('heading', { name: 'Change the temporary password' })).toBeVisible();
});

test('login and authenticated operator surfaces pass automated WCAG checks', async ({ page }) => {
  await page.goto('/ui/');
  await expect(page.getByRole('heading', { name: /create administrator|welcome back/i })).toBeVisible();
  await assertNoAxeViolations(page, 'login');

  await page.getByLabel('Email').fill('accessibility@example.test');
  await page.getByLabel('Password').fill('Accessibility-Test-Password-123!');
  await page.getByRole('button', { name: /create administrator|sign in/i }).click();
  await expect(page.getByRole('heading', { name: 'Change the temporary password' })).toBeVisible();
  await assertNoAxeViolations(page, 'forced password change');
  await page.route('**/api/v2/browser/password', route => route.fulfill({
    status: 400,
    json: {detail: "<class 'ValueError'>: current password is invalid"},
  }));
  await page.getByLabel('Current password').fill('Incorrect-Password-123!');
  await page.getByLabel('New password', { exact: true }).fill('Accessibility-Private-Password-456!');
  await page.getByLabel('Confirm new password').fill('Accessibility-Private-Password-456!');
  await page.getByRole('button', { name: 'Change password' }).click();
  await expect(page.getByRole('alert')).toHaveText('current password is invalid');
  await page.unroute('**/api/v2/browser/password');
  await page.getByLabel('Current password').fill('Accessibility-Test-Password-123!');
  await page.getByLabel('New password', { exact: true }).fill('Accessibility-Private-Password-456!');
  await page.getByLabel('Confirm new password').fill('Accessibility-Private-Password-456!');
  await page.getByRole('button', { name: 'Change password' }).click();
  await expect(page.getByText('Password changed. Sign in with your new password.')).toBeVisible();
  await page.getByLabel('Password').fill('Accessibility-Private-Password-456!');
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByRole('heading', { name: 'Proxy Workspace Overview' })).toBeVisible();

  for (const route of ['overview', 'hosts', 'certificates', 'access-lists', 'users', 'access-tokens', 'audit', 'settings']) {
    await page.goto(route === 'overview' ? '/ui/' : `/ui/${route}`);
    await assertNoAxeViolations(page, route);
  }

  await page.goto('/ui/certificates');
  const previousPage = page.getByRole('button', {name: 'Previous Page'});
  const nextPage = page.getByRole('button', {name: 'Next Page'});
  const showRange = (first, last, total) => page.getByText(
    `Showing ${first} to ${last} of ${total} certificate profiles`, {exact: true},
  );
  await expect(showRange(0, 0, 0)).toBeVisible();
  await expect(previousPage).toBeDisabled();
  await expect(nextPage).toBeDisabled();

  const certificates = Array.from({length: 10}, (_, index) => ({
    id: index + 1,
    nice_name: `Certificate ${String(index + 1).padStart(2, '0')}`,
    domain_names: [`cert-${index + 1}.example.test`],
    provider: 'other',
  }));
  await page.route('**/api/nginx/certificates', route => route.fulfill({json: certificates}));
  await page.reload();
  await expect(showRange(1, 8, 10)).toBeVisible();
  await expect(previousPage).toBeDisabled();

  const nameHeader = page.getByRole('columnheader', {name: 'Name', exact: true});
  const nameSort = nameHeader.getByRole('button', {name: 'Name', exact: true});
  const firstCertificate = page.getByRole('row').nth(1).getByRole('cell').first();
  await page.getByLabel('Certificate host assignment').focus();
  await page.keyboard.press('Tab');
  await expect(nameSort).toBeFocused();
  await expect(nameHeader).toHaveAttribute('aria-sort', 'ascending');
  await expect(firstCertificate).toContainText('Certificate 01');

  await page.keyboard.press('Enter');
  await expect(nameHeader).toHaveAttribute('aria-sort', 'descending');
  await expect(firstCertificate).toContainText('Certificate 10');
  await page.keyboard.press('Space');
  await expect(nameHeader).toHaveAttribute('aria-sort', 'ascending');
  await expect(firstCertificate).toContainText('Certificate 01');

  for (const label of ['Authority', 'Status', 'Expires']) {
    const header = page.getByRole('columnheader', {name: label, exact: true});
    await page.keyboard.press('Tab');
    await expect(header.getByRole('button', {name: label, exact: true})).toBeFocused();
    await page.keyboard.press('Enter');
    await expect(header).toHaveAttribute('aria-sort', 'ascending');
    await expect(page.locator('th[aria-sort]')).toHaveCount(1);
  }

  await nameSort.click();
  await expect(nameHeader).toHaveAttribute('aria-sort', 'ascending');
  await expect(firstCertificate).toContainText('Certificate 01');
  await nameSort.click();
  await expect(nameHeader).toHaveAttribute('aria-sort', 'descending');
  await expect(firstCertificate).toContainText('Certificate 10');
  await nameSort.click();
  await expect(firstCertificate).toContainText('Certificate 01');

  await nextPage.click();
  await expect(showRange(9, 10, 10)).toBeVisible();
  await expect(nextPage).toBeDisabled();
  // Exercise the store refresh without resetting pagination via a filter or reload.
  const certificateItem = '**/api/nginx/certificates/*';
  await page.route(certificateItem, route => {
    const request = route.request();
    const id = Number(new URL(request.url()).pathname.split('/').pop());
    if (request.method() !== 'DELETE' || id !== certificates.at(-1)?.id) {
      return route.abort();
    }
    certificates.pop();
    return route.fulfill({json: true});
  });
  const deleteCertificate = async name => {
    await page.getByRole('button', {name: 'Actions for ' + name, exact: true}).click();
    await page.getByRole('button', {name: 'Delete Certificate', exact: true}).click();
  };
  await deleteCertificate('Certificate 10');
  await expect(showRange(9, 9, 9)).toBeVisible();
  await expect(previousPage).toBeEnabled();
  await deleteCertificate('Certificate 09');
  await expect(showRange(1, 8, 8)).toBeVisible();
  await expect(page.getByRole('row', {name: /Certificate 01/})).toBeVisible();
  await expect(page.getByRole('row', {name: /Certificate 08/})).toBeVisible();
  await expect(previousPage).toBeDisabled();
  await expect(nextPage).toBeDisabled();
  await page.unroute(certificateItem);

  await page.getByLabel('Search certificate profiles').fill('No matching certificate');
  await expect(showRange(0, 0, 0)).toBeVisible();
  await expect(previousPage).toBeDisabled();
  await expect(nextPage).toBeDisabled();
  await page.unroute('**/api/nginx/certificates');

  await page.goto('/ui/access-tokens');
  await expect(page.getByLabel('Token owner')).toBeVisible();
  await page.getByRole('button', {name: 'Create token'}).click();
  await page.getByLabel('Token name').fill('Browser lifecycle token');
  await page.getByRole('button', {name: 'Create token'}).click();
  await expect(page.getByRole('region', {name: 'New access token'})).toBeVisible();
  await page.getByRole('button', {name: 'Dismiss token value'}).click();
  await page.getByRole('button', {name: 'Actions for Browser lifecycle token'}).click();
  await page.getByRole('button', {name: 'Extend expiry 90 days'}).click();
  await expect(page.getByText('Token expiry extended by 90 days')).toBeVisible();
  await page.getByRole('button', {name: 'Actions for Browser lifecycle token'}).click();
  await page.getByRole('button', {name: 'Rotate token'}).click();
  await page.getByRole('button', {name: 'Rotate token'}).last().click();
  await expect(page.getByRole('region', {name: 'New access token'})).toBeVisible();
  await page.getByRole('button', {name: 'Dismiss token value'}).click();
  const activeTokenRow = page.getByRole('row').filter({hasText: /Browser lifecycle token.*Active/});
  await activeTokenRow.getByRole('button', {name: 'Actions for Browser lifecycle token'}).click();
  await page.getByRole('button', {name: 'Revoke token'}).click();
  await page.getByRole('button', {name: 'Revoke token'}).last().click();
  await expect(page.getByText('Access token revoked')).toBeVisible();

  const csrf = (await page.context().cookies()).find(cookie => cookie.name === 'portwyrm_csrf');
  expect(csrf).toBeTruthy();
  const created = await page.request.post('/api/nginx/proxy-hosts', {
    headers: {'X-CSRF-Token': csrf.value},
    data: {
      domain_names: ['health-ui.example.test'],
      forward_scheme: 'http',
      forward_host: '127.0.0.1',
      forward_port: 9,
      target_kind: 'ip',
      enabled: 1,
    },
  });
  expect(created.ok(), await created.text()).toBeTruthy();
  await page.goto('/ui/hosts');
  await page.reload();
  await expect(page.getByText('health-ui.example.test')).toBeVisible();
  await expect(page.getByText('Enabled', {exact: true})).toBeVisible();
  await expect(page.getByTitle(/Reachability: Not checked/)).toBeVisible();
  await page.getByRole('button', {name: 'Actions for health-ui.example.test'}).click();
  await page.getByRole('button', {name: 'Probe Upstream Now'}).click();
  await expect(page.getByTitle(/Reachability: Offline/)).toBeVisible();
  await assertNoAxeViolations(page, 'host health states');

  const hostPageFixtures = Array.from({length: 11}, (_, index) => ({
    id: index + 1,
    domain_names: [`routing-${String(index + 1).padStart(2, '0')}.example.test`],
    forward_scheme: 'http',
    forward_host: '127.0.0.1',
    forward_port: 9,
    enabled: 1,
  }));
  await page.route('**/api/nginx/proxy-hosts', route => route.fulfill({json: hostPageFixtures}));
  await page.reload();

  const previousHostPage = page.getByRole('button', {name: 'Previous Page'});
  const nextHostPage = page.getByRole('button', {name: 'Next Page'});
  await expect(page.getByText('Showing 1 to 10 of 11 hosts', {exact: true})).toBeVisible();
  await expect(previousHostPage).toBeDisabled();
  await expect(nextHostPage).toBeEnabled();
  await nextHostPage.click();
  await expect(page.getByText('Showing 11 to 11 of 11 hosts', {exact: true})).toBeVisible();
  await expect(previousHostPage).toBeEnabled();

  const hostSearch = page.getByLabel('Search routing hosts');
  await hostSearch.fill('no-such-routing-domain');
  await expect(page.getByText('0 hosts', {exact: true})).toBeVisible();
  await expect(previousHostPage).toBeDisabled();
  await expect(nextHostPage).toBeDisabled();
  await expect(page.getByRole('button', {name: '1', exact: true})).toHaveCount(0);

  await hostSearch.clear();
  await expect(page.getByText('Showing 1 to 10 of 11 hosts', {exact: true})).toBeVisible();
  await expect(previousHostPage).toBeDisabled();
  await expect(nextHostPage).toBeEnabled();
  await nextHostPage.click();
  await expect(page.getByText('routing-11.example.test', {exact: true})).toBeVisible();
  await page.unroute('**/api/nginx/proxy-hosts');
});

test('login controls retain a keyboard-visible focus sequence', async ({ page }) => {
  await page.goto('/ui/');
  await expect(page.getByRole('heading', { name: /create administrator|welcome back/i })).toBeVisible();
  await page.getByLabel('Email').focus();
  await expect(page.getByLabel('Email')).toBeFocused();
  await page.keyboard.press('Tab');
  await expect(page.getByLabel('Password')).toBeFocused();
  await page.keyboard.press('Tab');
  await expect(page.getByRole('button', { name: /create administrator|sign in/i })).toBeFocused();
});
