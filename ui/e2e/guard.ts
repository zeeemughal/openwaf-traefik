// SPDX-License-Identifier: Apache-2.0
// Fails a test on Content-Security-Policy violations and uncaught page errors.
import { expect, test as base } from '@playwright/test';

interface Guard {
  violations: string[];
  errors: string[];
}

export const test = base.extend<{ guard: Guard }>({
  guard: [
    async ({ page }, use) => {
      const guard: Guard = { violations: [], errors: [] };
      await page.exposeFunction('__reportCsp', (text: string) => guard.violations.push(text));
      await page.addInitScript(() => {
        document.addEventListener('securitypolicyviolation', (e) => {
          (window as unknown as { __reportCsp: (t: string) => void }).__reportCsp(
            `${e.violatedDirective} blocked ${e.blockedURI} at ${e.sourceFile}:${e.lineNumber}`,
          );
        });
      });
      page.on('console', (message) => {
        const text = message.text();
        if (/Content Security Policy|Refused to/i.test(text)) guard.violations.push(text);
      });
      page.on('pageerror', (error) => guard.errors.push(String(error)));
      await use(guard);
      expect(guard.violations, 'CSP violations').toEqual([]);
      expect(guard.errors, 'uncaught page errors').toEqual([]);
    },
    { auto: true },
  ],
});

export { expect };
