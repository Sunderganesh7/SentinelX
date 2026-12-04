/**
 * Screenshots every dashboard page using headless Chromium.
 * Run: node screenshot.js
 */

const { chromium } = require('playwright');
const path = require('path');
const fs = require('fs');

const OUT = path.join(__dirname, '..', 'screenshots');
if (!fs.existsSync(OUT)) fs.mkdirSync(OUT, { recursive: true });

const PAGES = [
  { id: 'overview',  label: 'Overview' },
  { id: 'risk',      label: 'Risk Analysis' },
  { id: 'models',    label: 'ML Models' },
  { id: 'anomaly',   label: 'Anomaly Detection' },
  { id: 'sessions',  label: 'Session Inspector' },
];

async function main() {
  console.log('Launching Chromium...');
  const browser = await chromium.launch({ headless: true });
  const page = await browser.newPage();

  await page.setViewportSize({ width: 1440, height: 860 });

  // Disable animations for crisp screenshots
  await page.addInitScript(() => {
    document.addEventListener('DOMContentLoaded', () => {
      const style = document.createElement('style');
      style.textContent = '*, *::before, *::after { animation-duration: 0.01ms !important; transition-duration: 0.01ms !important; }';
      document.head.appendChild(style);
    });
  });

  console.log('Opening http://localhost:3000 ...');
  await page.goto('http://localhost:3000', { waitUntil: 'networkidle' });

  // Wait for data to load (loader disappears, sidebar appears)
  await page.waitForSelector('.sidebar', { timeout: 20000 });
  await page.waitForTimeout(3000); // ECharts renders

  for (let i = 0; i < PAGES.length; i++) {
    const p = PAGES[i];

    if (i > 0) {
      await page.click(`.nav-item:has-text("${p.label}")`);
      await page.waitForTimeout(2500); // charts animate in
    }

    const file = path.join(OUT, `0${i + 1}_${p.id}.png`);
    await page.screenshot({ path: file, type: 'png' });
    console.log(`  Saved: 0${i + 1}_${p.id}.png`);
  }

  await browser.close();
  console.log(`\nAll screenshots saved to: ${OUT}`);
}

main().catch(err => { console.error(err); process.exit(1); });
