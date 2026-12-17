import {expect, test} from 'playwright/test';
import AxeBuilder from '@axe-core/playwright';

test('administrator can change and restore the global key exchange policy', async ({page}) => {
  test.skip(process.env.PORTWYRM_INITIAL_ADMIN_REQUIRE_PASSWORD_CHANGE !== "0", "Use a fresh isolated SQLite test instance with the initial password change disabled");
  await page.goto('/ui/');
  await page.getByLabel('Email').fill('accessibility@example.test');
  await page.getByLabel('Password').fill('Accessibility-Test-Password-123!');
  await page.getByRole('button', {name: 'Sign in'}).click();
  await expect(page.getByRole('heading', {name: 'Proxy Workspace Overview'})).toBeVisible();
  for (const width of [1280,390]) {
    await page.setViewportSize({width,height:844});
    await page.goto('/ui/settings');
    await page.getByRole('tab',{name:/Runtime/}).click();
    const field=page.getByRole('combobox',{name:'Policy'});
    await expect(field).toHaveValue(width===1280?'hybrid_preferred':'system_default');
    await field.selectOption(width===1280?'system_default':'hybrid_preferred');
    await page.getByRole('button',{name:'Save global policy'}).click();
    await expect(page.getByText(/Global policy saved/)).toBeVisible();
    expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
    const audit=await new AxeBuilder({page}).include('#settings-panel-runtime').withTags(['wcag2a','wcag2aa']).analyze();
    expect(audit.violations).toEqual([]);
  }
});
