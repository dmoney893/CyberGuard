import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import ts from 'typescript';
import { test } from 'node:test';
import assert from 'node:assert/strict';

const source = readFileSync(new URL('../src/background.ts', import.meta.url), 'utf8');
const start = source.indexOf('async function enforceBlockedNavigation(');
const end = source.indexOf('\nfunction setSiteBlocked(', start);
const compiled = ts.transpileModule(source.slice(start, end), {
  compilerOptions: { target: ts.ScriptTarget.ES2022 },
}).outputText;
const rule = (domain, id = 1, type = 'block') => ({
  id, action: { type }, condition: { requestDomains: [domain] },
});
async function check(input, rules, current = input) {
  const updates = [];
  const context = vm.createContext({
    ORGANIZATION_RULE_START: 10000,
    parseWebsiteUrl: (input) => { const url = new URL(input); return /^https?:$/.test(url.protocol) ? url : null; },
    matchesDomain: (host, domain) => host === domain || host.endsWith(`.${domain}`),
    chrome: {
      declarativeNetRequest: { getDynamicRules: async () => rules },
      tabs: { get: async () => ({ url: current }), update: async (id, update) => updates.push({ id, ...update }) },
      runtime: { getURL: (path) => `chrome-extension://test/${path}` },
    },
  });
  vm.runInContext(compiled, context);
  await context.enforceBlockedNavigation(12, input);
  return updates;
}
test('cached personal pages and subdomains redirect without a network request', async () => {
  const updates = await check('https://www.example.com/path', [rule('example.com')]);
  assert.equal(updates.length, 1);
  assert.match(updates[0].url, /personal=1#https:\/\/www.example.com\/path$/);
});
test('organization blocks retain the team interstitial', async () => {
  const [update] = await check('https://example.com/', [rule('example.com', 10001)]);
  assert.ok(update);
  assert.ok(!update.url.includes('personal=1'));
});
test('unrelated domains and suffix lookalikes stay open', async () => {
  assert.equal((await check('https://notexample.com/', [rule('example.com')])).length, 0);
});
test('warning continuations and approved sites are not blocked by the fallback', async () => {
  assert.equal((await check('https://example.com/', [rule('example.com', 10001, 'redirect')])).length, 0);
  assert.equal((await check('https://example.com/', [])).length, 0);
});
test('a stale navigation cannot redirect a tab that has moved elsewhere', async () => {
  assert.equal((await check('https://example.com/', [rule('example.com')], 'https://safe.example/')).length, 0);
});
test('extension pages cannot redirect in a loop', async () => {
  assert.equal((await check('chrome-extension://test/blocked.html', [rule('test')])).length, 0);
});
