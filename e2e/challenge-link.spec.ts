import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('the page links to the Challenge in Hybrid Wire and has none of its own', async ({ page }) => {
  await page.setViewportSize({ width: 380, height: 800 });
  await page.goto('./');
  const link = page.locator('.cl-hero + .challenge-callout a');
  await expect(link).toHaveText('\u{1F3AF} Challenge \u2014 try it in Hybrid Wire \u2192');
  await expect(link).toHaveAttribute('href', 'https://systemslibrarian.github.io/crypto-lab-hybrid-wire/#challenge');
  await expect(page.locator('#challenge')).toHaveCount(0);
  const { violations } = await new AxeBuilder({ page }).include('.challenge-callout').analyze();
  expect(violations).toEqual([]);
  expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth)).toBeLessThanOrEqual(0);
});
