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

  await test.step('Trim audit search without losing active filters', async () => {
    const auditRows = [
      {id: 1, actor_name: 'Operator A', resource_label: 'Proxy Host Added', outcome: 'success'},
      {id: 2, actor_name: 'Operator A', resource_label: 'Proxy  Host Updated', outcome: 'success'},
      {id: 3, actor_name: 'Operator A', resource_label: 'Proxy Host Failed', outcome: 'failure'},
      {id: 4, actor_name: 'Operator B', resource_label: 'Proxy Host Removed', outcome: 'success'},
    ].map(row => ({...row, created_on: '2026-01-01T00:00:00Z', action: 'Updated'}));
    await page.route('**/api/audit-log', route => route.fulfill({json: auditRows}));
    await page.goto('/ui/audit');
    const auditSearch = page.getByRole('textbox', {name: 'Search audit logs'});
    const auditRecords = page.locator('table tbody tr');
    await page.getByLabel('Audit actor').selectOption('Operator A');
    await page.getByLabel('Audit outcome').selectOption('Success');
    for (const query of ['proxy host', '  pRoXy host  ']) {
      await auditSearch.fill(query);
      await expect(auditRecords).toHaveCount(1);
      await expect(auditRecords.first()).toContainText('Proxy Host Added');
    }
    await auditSearch.fill('proxy  host');
    await expect(auditRecords).toHaveCount(1);
    await expect(auditRecords.first()).toContainText('Proxy  Host Updated');
    await auditSearch.fill('  ');
    await expect(auditRecords).toHaveCount(2);
    await expect(auditRecords.first()).toContainText('Proxy Host Added');
    await expect(auditRecords.last()).toContainText('Proxy  Host Updated');
    await page.unroute('**/api/audit-log');
  });

  await page.route('**/api/users', route => route.fulfill({json: [
    {id: 21, nickname: 'night.shift', name: 'Riley Chen'},
    {id: 22, nickname: 'weekend.shift', name: 'Dana Park'},
    {id: 23, nickname: 'policy.steward', name: 'Sam Taylor'},
  ]}));
  await page.route('**/api/nginx/access-lists', route => route.fulfill({json: [
    {
      id: 31,
      name: 'Relay operators',
      owner_user_id: 23,
      identity_ids: [99, 21],
      clients: [{directive: 'allow', address: '192.0.2.0/24'}],
    },
    {id: 32, name: 'Backup operators', identity_ids: [22]},
  ]}));
  await page.goto('/ui/access-lists');
  const accessListSearch = page.getByPlaceholder('Search access list names, rules, assigned usernames...');
  const relayList = page.getByRole('heading', {name: 'Relay operators'});
  const backupList = page.getByRole('heading', {name: 'Backup operators'});
  await expect(relayList).toBeVisible();
  await expect(backupList).toBeVisible();
  for (const query of ['NIGHT.SHIFT', 'riley chen', 'POLICY.STEWARD', 'relay operators', '192.0.2.0/24']) {
    await accessListSearch.fill(query);
    await expect(relayList, `access list matching "${query}"`).toBeVisible();
    await expect(backupList).toHaveCount(0);
  }
  await page.unroute('**/api/users');
  await page.unroute('**/api/nginx/access-lists');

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

  await test.step('Track the active identity only while the list is open', async () => {
    await page.goto('/ui/access-lists');
    await page.getByRole('button', {name: 'Create Access List'}).click();
    const identities = page.getByRole('combobox', {name: 'Authorized identities (0)'});
    const identityChoices = page.getByRole('listbox', {name: 'Authorized identities (0) options'});
    const firstIdentity = identityChoices.getByRole('option').first();
    await identities.focus();
    await expect(firstIdentity).toBeVisible();
    const activeIdentityId = await firstIdentity.getAttribute('id');
    expect(activeIdentityId).toBeTruthy();
    await expect(identities).toHaveAttribute('aria-activedescendant', activeIdentityId);

    await identities.press('Escape');
    await expect(identities).toHaveAttribute('aria-expanded', 'false');
    await expect(identities).toBeFocused();
    await expect(identityChoices).toHaveCount(0);
    await expect(identities).not.toHaveAttribute('aria-activedescendant');

    await identities.press('ArrowDown');
    await expect(firstIdentity).toBeVisible();
    await expect(identities).toHaveAttribute('aria-activedescendant', activeIdentityId);

    await identities.fill('no-such-test-identity');
    await expect(identityChoices.getByText('No matching identities')).toBeVisible();
    await expect(identities).not.toHaveAttribute('aria-activedescendant');

    await identities.fill('');
    await expect(firstIdentity).toBeVisible();
    await identities.press('Enter');
    await expect(page.getByRole('combobox', {name: 'Authorized identities (1)'})).toBeFocused();
  });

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

  const tokenActions = page.getByRole('button', {name: 'Actions for Browser lifecycle token'});
  await tokenActions.click();
  await page.getByRole('button', {name: 'Rotate token'}).click();
  const rotateConfirmation = page.getByRole('alertdialog', {name: 'Rotate access token?'});
  await expect(rotateConfirmation.getByRole('button', {name: 'Rotate token'})).toBeFocused();
  const rotationRequests = [];
  const recordRotation = request => {
    if (request.method() === 'POST' && new URL(request.url()).pathname.endsWith('/rotate')) {
      rotationRequests.push(request.method());
    }
  };
  page.on('request', recordRotation);
  await page.keyboard.press('Escape');
  await expect(rotateConfirmation).toHaveCount(0);
  await expect(tokenActions).toBeFocused();
  expect(rotationRequests).toEqual([]);
  await page.getByRole('button', {name: 'Actions for Browser lifecycle token'}).click();
  await page.getByRole('button', {name: 'Rotate token'}).click();
  await page.getByRole('button', {name: 'Rotate token'}).last().click();
  await expect.poll(() => rotationRequests.length).toBe(1);
  page.off('request', recordRotation);
  await expect(page.getByRole('region', {name: 'New access token'})).toBeVisible();
  await page.getByRole('button', {name: 'Dismiss token value'}).click();
  const activeTokenRow = page.getByRole('row').filter({hasText: /Browser lifecycle token.*Active/});
  await activeTokenRow.getByRole('button', {name: 'Actions for Browser lifecycle token'}).click();
  await page.getByRole('button', {name: 'Revoke token'}).click();
  await page.getByRole('button', {name: 'Revoke token'}).last().click();
  await expect(page.getByText('Access token revoked')).toBeVisible();

  const dummyToken = 'portwyrm-clipboard-test-token';
  await page.route('**/api/v2/tokens', route => {
    if (route.request().method() !== 'POST') return route.continue();
    return route.fulfill({json: {
      id: 999,
      name: 'Clipboard test token',
      scopes: ['proxy_hosts:read'],
      token: dummyToken,
    }});
  });
  await page.getByRole('button', {name: 'Create token'}).click();
  await page.getByLabel('Token name').fill('Clipboard test token');
  await page.getByRole('button', {name: 'Create token'}).click();

  const reveal = page.getByRole('region', {name: 'New access token'});
  const copy = reveal.getByRole('button', {name: 'Copy', exact: true});
  const success = page.getByText('Access token copied', {exact: true});
  const manualCopy = page.getByText('Unable to copy the access token. Select the token above and copy it manually.');
  const pageErrors = [];
  page.on('pageerror', error => pageErrors.push(error.message));

  for (const clipboard of ['missing', 'denied']) {
    await test.step(`copy with clipboard ${clipboard}`, async () => {
      await page.evaluate(mode => {
        Object.defineProperty(navigator, 'clipboard', {
          configurable: true,
          value: mode === 'missing' ? undefined : {
            writeText: text => Promise.reject(new Error(`Denied: ${text}`)),
          },
        });
      }, clipboard);

      await copy.click();
      await expect.soft(manualCopy).toHaveCount(1, {timeout: 1500});
      await expect(success).toHaveCount(0);
      await expect(reveal.getByText(dummyToken, {exact: true})).toBeVisible();
      if (await manualCopy.count()) {
        await page.getByRole('status').filter({has: manualCopy}).getByRole('button', {name: 'Dismiss notification'}).click();
      }
    });
  }

  await page.evaluate(() => {
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: {writeText: text => new Promise(resolve => {
        window.clipboardWrite = {text, resolve};
      })},
    });
  });
  await copy.click();
  await expect.poll(() => page.evaluate(() => window.clipboardWrite?.text)).toBe(dummyToken);
  await expect(success).toHaveCount(0);
  await page.evaluate(() => {
    window.clipboardWrite.resolve();
    delete window.clipboardWrite;
    delete navigator.clipboard;
  });
  await expect(success).toBeVisible();
  expect(pageErrors).toEqual([]);
  await reveal.getByRole('button', {name: 'Dismiss token value'}).click();
  await page.unroute('**/api/v2/tokens');

  await page.goto('/ui/hosts');
  await page.getByRole('button', {name: 'New Host'}).click();
  const hostName = page.getByPlaceholder('app.example.com, api.example.com');
  await hostName.fill('unsaved.example.test');
  const cancelHostEditor = page.getByRole('button', {name: 'Cancel', exact: true});
  await cancelHostEditor.focus();
  await cancelHostEditor.press('Enter');
  const discardChanges = page.getByRole('alertdialog', {name: 'Discard unsaved changes?'});
  const discardButton = discardChanges.getByRole('button', {name: 'Discard changes'});
  await expect(discardButton).toBeFocused();

  await discardButton.press('Escape');
  await expect(discardChanges).toHaveCount(0);
  await expect(cancelHostEditor).toBeFocused();
  await expect(hostName).toHaveValue('unsaved.example.test');

  await cancelHostEditor.press('Enter');
  await discardButton.click();
  await expect(hostName).toHaveCount(0);

  await test.step('host domain copy feedback follows the clipboard result', async () => {
    await page.route('**/api/nginx/proxy-hosts', route => route.fulfill({json: [{
      id: 301,
      domain_names: ['primary.example.test', 'alias.example.test'],
      forward_scheme: 'http',
      forward_host: '127.0.0.1',
      forward_port: 9,
      enabled: 1,
    }]}));
    await page.goto('/ui/hosts');
    const row = page.getByRole('row').filter({has: page.getByRole('link', {name: 'primary.example.test'})});
    const copyOne = row.getByRole('button', {name: 'Copy source domain primary.example.test'});
    const copyAll = row.getByTitle('Copy all domains to clipboard');
    const copiedOne = copyOne.locator('svg.lucide-check');
    const copiedAll = copyAll.getByText('Copied!', {exact: true});
    const copyError = page.getByRole('status').filter({
      hasText: 'Unable to copy routing domains. Select the domain text to copy it manually.',
    });

    for (const clipboard of ['denied', 'missing']) {
      await page.evaluate(mode => {
        Object.defineProperty(navigator, 'clipboard', {
          configurable: true,
          value: mode === 'missing' ? undefined : {
            writeText: () => Promise.reject(new Error('Clipboard access denied')),
          },
        });
      }, clipboard);
      for (const [button, indicator] of [[copyOne, copiedOne], [copyAll, copiedAll]]) {
        await button.click();
        await expect(indicator).toHaveCount(0);
        await expect(copyError).toBeVisible();
        await copyError.getByRole('button', {name: 'Dismiss notification'}).click();
      }
    }

    for (const [button, indicator, expectedText] of [
      [copyOne, copiedOne, 'primary.example.test'],
      [copyAll, copiedAll, 'primary.example.test, alias.example.test'],
    ]) {
      await page.evaluate(() => {
        Object.defineProperty(navigator, 'clipboard', {
          configurable: true,
          value: {writeText: text => new Promise(resolve => {
            window.hostClipboardWrite = {text, resolve};
          })},
        });
      });
      await button.click();
      await expect.poll(() => page.evaluate(() => window.hostClipboardWrite?.text)).toBe(expectedText);
      await expect(indicator).toHaveCount(0);
      await page.evaluate(() => {
        window.hostClipboardWrite.resolve();
        delete window.hostClipboardWrite;
        delete navigator.clipboard;
      });
      await expect(indicator).toBeVisible();
    }
    await page.unroute('**/api/nginx/proxy-hosts');
  });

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

  await test.step('Reset audit filters with the keyboard', async () => {
    const auditApi = '**/api/audit-log';
    const auditRows = [
      {id: 1, actor_name: 'Operator A', resource_label: 'Proxy one', outcome: 'success'},
      {id: 2, actor_name: 'Operator A', resource_label: 'Proxy two', outcome: 'failure'},
      {id: 3, actor_name: 'Operator B', resource_label: 'Proxy three', outcome: 'success'},
      {id: 4, actor_name: 'Operator A', resource_label: 'Certificate one', outcome: 'success'},
    ].map(row => ({...row, created_on: '2026-01-01T00:00:00Z', action: 'Updated'}));
    await page.route(auditApi, route => route.fulfill({json: auditRows}));
    await page.goto('/ui/audit');
    const auditSearch = page.getByRole('textbox', {name: 'Search audit logs'});
    const auditActor = page.getByLabel('Audit actor');
    const auditOutcome = page.getByLabel('Audit outcome');
    const resetAudit = page.getByRole('button', {name: 'Reset filters', exact: true});
    const auditRecords = page.locator('table tbody tr');
    await expect(auditRecords).toHaveCount(4);
    await expect(resetAudit).toHaveCount(0);

    await auditSearch.fill('Proxy');
    await auditActor.selectOption('Operator A');
    await auditOutcome.selectOption('Success');
    await expect(auditRecords).toHaveCount(1);
    await expect(auditRecords.first()).toContainText('Proxy one');

    const auditWrites = [];
    const recordAuditWrite = request => {
      if (!['GET', 'HEAD'].includes(request.method())) {
        auditWrites.push(request.method());
      }
    };
    page.on('request', recordAuditWrite);
    await auditOutcome.focus();
    await page.keyboard.press('Tab');
    await expect(resetAudit).toBeFocused({timeout: 2500});
    await page.keyboard.press('Enter');
    await expect(auditSearch).toBeFocused();
    await expect(auditSearch).toHaveValue('');
    await expect(auditActor).toHaveValue('all');
    await expect(auditOutcome).toHaveValue('all');
    await expect(auditRecords).toHaveCount(4);
    await expect(resetAudit).toHaveCount(0);
    expect(auditWrites).toEqual([]);
    page.off('request', recordAuditWrite);
  });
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
