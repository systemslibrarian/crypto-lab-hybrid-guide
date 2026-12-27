import { test, expect, type Page } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

/*
 * Research note for ePrint 2026/3182 (Li, Wang, Wang, Guan, Wang, Gao;
 * received 2026-12-03). Expected strings come from the source: abstract —
 * PQLint static analysis, 28 open-source projects, 19 security issues in 13
 * projects, issues confirmed and patched by developers; body — risk type
 * "Missing Context Binding" (ciphertexts, public keys), 16 of 18 affected
 * projects bind context at the protocol level such as the TLS transcript hash.
 * The paper's patched count differs between abstract (10) and conclusion (7),
 * so the note gives no number.
 */
const here = dirname(fileURLToPath(import.meta.url));
const ID = 'hybrid-impl-study';
const STANDARDIZED = /(ML-KEM|ML-DSA|FN-DSA|AES|X25519|P-256|P-384|X-Wing|HPKE)/;
const NEGATED = /\bnot (?:a |an )?(?:mathematical |general )?(?:break|broken)\b/gi;
function breakWordingNearPrimitive(text: string): string[] {
  const cleaned = text.replace(NEGATED, 'NEGATED');
  const hits: string[] = [];
  for (const m of cleaned.matchAll(/\b(broken|break|breaks|insecure)\b/gi)) {
    const window = cleaned.slice(Math.max(0, m.index! - 80), m.index! + 80);
    if (STANDARDIZED.test(window)) hits.push(window);
  }
  return hits;
}
const norm = (s: string) => s.replace(/\s+/g, ' ').trim();
/** Same normalization the baseline was captured with. */
const snap = (s: string) =>
  norm(s)
    .replace(/\b[0-9A-Fa-f]{8,}\b/g, '<hex>')
    .replace(/(?:\b[0-9A-F]{2}\b ){7}\b[0-9A-F]{2}\b/g, '<fingerprint>')
    .replace(/\b[0-9a-f]{6,}…/g, '<hex…>')
    .replace(/\b\d{8,}\b/g, '<num>')
    .replace(/\b6[34]-bit\b/g, '<6x>-bit')
    // Candidate keys are random, so identical builds can match different byte counts.
    // Normalize only that numerator; retain the pinned 32-byte key width.
    .replace(/best candidate matched \d+\/32 bytes/g, 'best candidate matched <random>/32 bytes');
async function noteText(page: Page) {
  await page.goto('./');
  const note = page.locator(`#${ID}`);
  await expect(note).toBeVisible();
  return norm(await note.innerText());
}

test.describe('Hybrid-KEM implementation study note (ePrint 2026/3182)', () => {
  test('(a) source ID and official link', async ({ page }) => {
    const t = await noteText(page);
    expect(t).toContain('ePrint 2026/3182');
    expect(t).toContain('Li et al.');
    await expect(page.locator(`#${ID} a`)).toHaveAttribute('href', 'https://eprint.iacr.org/2026/3182');
  });

  test('(b) date and classification', async ({ page }) => {
    const t = await noteText(page);
    expect(t).toContain('Research update — 8 December 2026');
    expect(t).toContain('received 3 December 2026');
    expect(t).toContain('preprint · empirical implementation study');
  });

  test('(c) scope caveats, 2–4 sentences, inside the transcript-binding exhibit', async ({ page }) => {
    const t = await noteText(page);
    for (const s of ['28 open-source projects', '19 security issues in 13', 'confirmed and patched', 'ciphertexts and public keys', 'TLS transcript hash', 'does not show that hybrid combiners in general fail', 'does not reproduce']) {
      expect(t).toContain(s);
    }
    // No patched count: the paper's abstract and conclusion disagree.
    expect(t).not.toMatch(/\b(7|10|seven|ten) (issues )?(have been |were )?(confirmed|patched)/i);
    const body = t.slice(t.indexOf('):') + 2);
    const sentences = body.split(/(?<=\.)\s+(?=[A-Z])/).filter((x) => x.trim().length > 0);
    expect(sentences.length).toBeGreaterThanOrEqual(2);
    expect(sentences.length).toBeLessThanOrEqual(4);
    await expect(page.locator(`#real-context #${ID}`)).toHaveCount(1);
  });

  test('(d) no break/insecure wording next to a standardized primitive', async ({ page }) => {
    expect(breakWordingNearPrimitive(await noteText(page))).toEqual([]);
  });

  test('(e) lab outputs and the exhibit results are unchanged apart from the note and the Challenge link', async ({ page }) => {
    const baseline = JSON.parse(readFileSync(join(here, 'claims-baseline.json'), 'utf8'));
    await page.goto('./');
    await page.waitForLoadState('networkidle');
    await page.waitForTimeout(800);
    const visible = String(await page.evaluate(`document.getElementById('${ID}')?.remove(), document.querySelector('.challenge-callout')?.remove(), document.body.innerText`));
    const all = String(await page.evaluate(`document.body.textContent`));
    const sha = (s: string) => createHash('sha256').update(snap(s)).digest('hex');
    expect(sha(visible)).toBe(baseline.sha256);
    expect(sha(all)).toBe(baseline.textContentSha256);
    for (const c of ['same', 'inverse', 'fresh'] as const) {
      await page.selectOption('#context-case', c);
      await page.click('#context-run');
      await expect(page.locator('#context-output')).toBeVisible();
      expect(await page.locator('#context-rows tr').allInnerTexts()).toEqual(baseline.contextCases[c].rows);
      expect(await page.locator('#context-status').innerText()).toBe(baseline.contextCases[c].status);
    }
  });

  test('(f) README carries the same citation', () => {
    const readme = readFileSync(join(here, '..', 'README.md'), 'utf8');
    const line = readme.split('\n').find((l) => l.includes('ePrint 2026/3182'))!;
    expect(line).toContain('](https://eprint.iacr.org/2026/3182)');
    expect(line).toContain('preprint · empirical implementation study');
    expect(line).toContain('does not show that hybrid combiners in general fail');
    expect(breakWordingNearPrimitive(line)).toEqual([]);
    expect(readme).not.toMatch(/opencryptology\.org|utm_/);
  });
});
