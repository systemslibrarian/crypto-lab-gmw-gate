import { expect, test } from '@playwright/test';
import { boot } from './gate';

const dois = ['10.1145/28395.28420', '10.1109/SFCS.1982.38', '10.1145/3812.3818', '10.1007/978-3-319-22174-8_3', '10.1016/j.ipl.2020.105975', '10.1007/3-540-46766-1_34', '10.1007/978-3-540-45146-4_9', '10.1007/978-3-642-32009-5_40'];

test('Further reading is initially visible outside main with pinned links in order', async ({ page }) => {
  await boot(page, 'dark');
  const section = page.locator('#further-reading');
  await expect(section).toBeVisible();
  await expect(section.getByRole('heading', { name: 'Further reading' })).toBeVisible();
  expect(await section.evaluate((node) => node.closest('main'))).toBeNull();
  await expect(section.locator('li')).toHaveCount(9);
  await expect(section.locator('a[href="https://www.wisdom.weizmann.ac.il/~oded/PSX/prot.pdf"]')).toHaveCount(1);
  const links = section.locator('a[href^="https://doi.org/"]');
  await expect(links).toHaveCount(dois.length);
  expect(await links.evaluateAll((nodes) => nodes.map((node) => ({ text: node.textContent, href: (node as HTMLAnchorElement).href })))).toEqual(
    dois.map((doi) => ({ text: `doi:${doi}`, href: `https://doi.org/${doi}` })),
  );

  await page.getByRole('tab', { name: 'Challenge', exact: true }).click();
  await expect(page.locator('#challenge')).toBeVisible();
  await expect(section).toBeVisible();
});
