// Exercise production bundles without starting the VPN or contacting any servers.
import { mkdir, mkdtemp } from 'node:fs/promises';
import assert from 'node:assert/strict';
import { build } from 'vite';
import { chromium } from 'playwright';

const fixtures = {
  status: { state: 'disconnected', selected_node_tag: 'auto', dpi: { available: true }, traffic: {}, service: {}, openvpn: {} },
  settings: {
    mode: 'tun', mixed_port: 20808, mtu: 9000, clash_api_port: 29090,
    per_app: { mode: 'global', targets: [], presets: [] },
    dpi: { preset: 'general', game_filter: 'all', ipset_mode: 'loaded', custom_domains: [] },
    openvpn: { enabled: false, custom_domains: [], custom_cidrs: [] }, custom_rules: [],
  },
  profiles: { profiles: [] },
  connections: { connections: [] },
  'perapp/scan': { apps: [] },
  'dpi/presets': { presets: [{ id: 'general', label: 'general (Основной)' }] },
  'rules/catalog': { groups: [{
    id: 'dpi_games', title: 'DPI: Игры и матчмейкинг (Rocket League / Epic)', layer: 'dpi',
    group_enabled: true, route_label: 'Готово для DPI (сейчас DPI выкл · Через VPN)',
    active_count: 1, total_count: 1, effective_route: 'vpn', item_kind: 'domain',
    items: [{ value: 'example.org', kind: 'domain', builtin: true, enabled: true }],
  }] },
};

async function checkWindowAndDNS(page) {
  await page.addInitScript(() => {
    window.events = [];
    const listeners = {};
    window.runtime = {
      EventsEmit: (...args) => window.events.push(args),
      EventsOn: (key, fn) => { listeners[key] = fn; return () => delete listeners[key]; },
    };
    window.closePrompt = (failed = false) => listeners['window:ask'](failed);
  });
  await page.reload();
  await page.locator('.nav-item').last().click();
  const mode = page.getByRole('combobox', { name: 'When closing the window' });
  assert.equal(await mode.inputValue(), 'exit');
  await mode.selectOption('ask');
  await page.reload();
  await page.locator('.nav-item').last().click();
  assert.equal(await mode.inputValue(), 'ask');
  assert.deepEqual(await page.evaluate(() => window.events.at(-1)), ['window:configure', 'ask', 'en']);
  await page.evaluate(() => window.closePrompt());
  const dialog = page.getByRole('dialog');
  await dialog.getByRole('button', { name: 'Minimize to tray' }).waitFor();
  if (shots) await page.screenshot({ animations: 'disabled', path: shots + '/tray-choice-en-900x600.png' });
  await page.keyboard.press('Escape');
  await dialog.waitFor({ state: 'detached' });
  assert.ok(await page.evaluate(() => !window.events.some(e => e[0] === 'window:choice')));
  await page.evaluate(() => window.closePrompt());
  await dialog.getByRole('button', { name: 'Minimize to tray' }).click();
  assert.deepEqual(await page.evaluate(() => window.events.at(-1)), ['window:choice', 'tray']);
  await mode.selectOption('tray');
  assert.deepEqual(await page.evaluate(() => window.events.at(-1)), ['window:configure', 'tray', 'en']);
  await page.evaluate(() => window.closePrompt(true));
  await dialog.getByText('Tray icon unavailable').waitFor();
  await dialog.getByRole('button', { name: 'Quit' }).click();
  assert.deepEqual(await page.evaluate(() => window.events.at(-1)), ['window:choice', 'exit']);
  await mode.selectOption('exit');
  await page.locator('.nav-item').nth(1).click();
  const dns = page.getByRole('combobox', {name: 'DNS for DPI domains'});
  assert.equal(await dns.inputValue(), 'direct');
  await dns.selectOption('remote');
  await page.getByText(/lookups use the tunnel/).waitFor();
  await page.reload();
  await page.locator('.nav-item').nth(1).click();
  assert.equal(await dns.inputValue(), 'remote');
  if (shots) {
    const name = 'deffron-dpi';
    await page.mouse.move(0, 0);
    await page.screenshot({ animations: 'disabled', path: `${shots}/${name}-dns-en-900x600.png` });
  }
  await dns.selectOption('direct');
  await page.getByText(/direct resolver sees/).waitFor();
}

async function checkExternalIP(page, settings) {
  const status = { ...fixtures.status, active_profile_id: 'demo' };
  const node = { id: 'north', tag: 'north', name: 'North', server: 'north.test', port: 443, protocol: 'tls', last_ping_ms: 64 };
  const profiles = ['demo', 'second'].map(id => ({ id, name: id, nodes: [node] }));
  const direct = { ip: '198.51.100.7', country: 'US', via_vpn: false };
  const vpn = { ip: '203.0.113.8', country: 'NL', via_vpn: true };
  const checks = [];
  let answer = direct;
  let finishSwitch;
  const switching = new Promise(resolve => { finishSwitch = resolve; });
  await page.route('http://ui.test/api/**', async route => {
    const req = route.request();
    const { pathname, searchParams } = new URL(req.url());
    if (pathname === '/api/status') return route.fulfill({ json: status });
    if (pathname === '/api/profiles') return route.fulfill({ json: { profiles } });
    if (pathname === '/api/nodes/select') {
      await switching;
      status.current_resolved = status.selected_node_tag = req.postDataJSON().node_tag;
      return route.fulfill({ json: { ok: true } });
    }
    if (pathname === '/api/ip') {
      checks.push(req.method() + ' ' + searchParams.get('via'));
      return route.fulfill({ json: await answer });
    }
    return route.fallback();
  });

  // Control the status poll and the short delay before the automatic VPN check.
  await page.clock.install({ time: new Date('2026-01-01T00:00:00Z') });
  await page.clock.pauseAt(new Date('2026-01-01T00:00:10Z'));
  const updateStatus = async patch => {
    Object.assign(status, patch);
    await page.clock.fastForward(1250);
  };
  const unavailable = page.getByRole('button', { name: 'IP check unavailable', disabled: true });
  const refresh = page.getByTitle('Refresh public IP');
  const retry = page.getByRole('button', { name: /VPN IP.*Check failed. Retry/ });
  const masked = page.getByText('20*.***.***.*** · NL', { exact: true });
  const waitForCheck = async () => {
    await page.getByRole('button', { name: /VPN IP.*checking/, disabled: true }).waitFor();
    assert.doesNotMatch(await page.locator('main').innerText(), /203\.0\.113|198\.51\.100/);
    await page.clock.fastForward(700);
  };

  await page.reload();
  const manual = page.getByRole('button', { name: 'Check network IP' });
  await manual.waitFor();
  await page.clock.fastForward(2000);
  assert.deepEqual(checks, []);
  await manual.click();
  await page.getByRole('button', { name: /Network IP.*19\*.*US/ }).click();
  await page.getByText(direct.ip + ' · US').waitFor();

  // Hold a direct result across a connection change. It must never replace the VPN IP.
  let finishDirect;
  answer = new Promise(resolve => { finishDirect = resolve; });
  const delayed = page.waitForRequest('**/api/ip?via=direct');
  await refresh.click();
  await delayed;
  await updateStatus({ state: 'connecting' });
  await unavailable.waitFor();
  assert.ok(await refresh.isDisabled());
  answer = vpn;
  await updateStatus({ state: 'connected', started_at: '2026-01-01T00:00:15Z', current_resolved: 'auto (South)' });
  await waitForCheck();
  await masked.waitFor();
  finishDirect(direct);
  const vpnButton = page.getByRole('button', { name: /VPN IP.*NL/ });
  assert.equal(await vpnButton.getAttribute('aria-pressed'), 'false');
  assert.match(await vpnButton.getAttribute('title'), /Show IP.*Apps.*different IP/);
  await page.locator('.language-switch [lang=ru]').click();
  await page.getByRole('button', { name: /IP VPN.*NL/ }).waitFor();
  assert.ok(await page.locator('main').evaluate(n => n.scrollWidth <= n.clientWidth));
  if (shots) {
    await page.mouse.move(0, 0);
    await page.screenshot({ animations: 'disabled', path: shots + '/vpn-ip-ru-900x600.png' });
  }
  await page.locator('.language-switch [lang=en]').click();
  await masked.click();
  await page.getByText(vpn.ip + ' · NL').waitFor();

  // Automatic failover, a restart on the same node and a profile change all need fresh checks.
  for (const change of [{ current_resolved: 'auto (East)' }, { started_at: '2026-01-01T00:00:30Z' }, { active_profile_id: 'second' }]) {
    await updateStatus(change);
    await waitForCheck();
    await masked.waitFor();
    await masked.click();
    await page.getByText(vpn.ip + ' · NL').waitFor();
  }

  await page.getByText('North', { exact: true }).click();
  await unavailable.waitFor();
  assert.equal(await page.getByText(vpn.ip + ' · NL').count(), 0);
  await page.clock.fastForward(1500);
  answer = direct;
  finishSwitch();
  await waitForCheck();
  await retry.waitFor();
  assert.doesNotMatch(await page.locator('main').innerText(), /198\.51\.100|19\*.*US/);
  answer = vpn;
  await retry.click();
  await masked.waitFor();
  answer = { ip: '', via_vpn: true };
  await refresh.click();
  await retry.waitFor();
  assert.equal(await masked.count(), 0);
  await updateStatus({ state: 'stopping' });
  await unavailable.waitFor();
  await updateStatus({ state: 'error' });
  await page.getByText('Could not start the core', { exact: true }).waitFor();
  await unavailable.waitFor();
  await updateStatus({ state: 'disconnected' });
  await manual.waitFor();
  answer = vpn;
  await manual.click();
  await page.getByRole('button', { name: /Network IP.*Check failed. Retry/ }).waitFor();
  settings.dry_run_mode = true;
  await page.reload();
  await unavailable.waitFor();
  await page.clock.fastForward(2000);
  assert.deepEqual(checks, ['POST direct', 'POST direct', ...Array(7).fill('POST vpn'), 'POST direct']);
}

const clientName = 'Deffron Connect';
const demoProfile = {
  id: 'demo', name: 'Europe', url: 'https://example.test/nodes', sub_info: {}, updated_at: '2026-01-01T00:00:00Z',
  nodes: [
    ['Amsterdam', 'vless', 42], ['Frankfurt', 'shadowsocks', 53], ['Stockholm', 'vless', 61],
    ['Helsinki', 'vless', 68], ['Warsaw', 'trojan', 77], ['Paris', 'vless', 86],
  ].map(([name, protocol, last_ping_ms]) => ({
    id: name, tag: name, name, protocol, last_ping_ms, server: name.toLowerCase() + '.example-node-for-layout-checks.test', port: 443,
  })),
};

async function checkDeffronDashboard(page, language, width) {
  const toggle = page.locator('.topbar .btn-icon');
  for (const theme of ['dark', 'light']) {
    await page.locator(`html[data-theme="${theme}"]`).waitFor();
    assert.equal(await page.title(), clientName);
    for (const [selector, minWidth, minHeight] of [
      ['.brand-bar img.brand-wordmark-deffron', 100, 16],
      ['.tunnel-overview img.brand-emblem', 32, 32],
    ]) {
      const image = page.locator(selector);
      assert.equal(await image.getAttribute('alt'), clientName);
      const fits = await image.evaluate(async (img, [w, h]) => {
        await img.decode();
        const box = img.getBoundingClientRect();
        const parent = img.parentElement.getBoundingClientRect();
        return img.checkVisibility() && box.width >= w && box.height >= h &&
          box.left >= parent.left && box.right <= parent.right &&
          box.top >= parent.top && box.bottom <= parent.bottom;
      }, [minWidth, minHeight]);
      assert.ok(fits, `${selector} too small or clipped (${theme}, ${language}, ${width}px)`);
    }
    await page.getByText('Amsterdam', { exact: true }).waitFor();
    const fits = await page.locator('.node-panel .table-container').evaluate(el => el.scrollWidth <= el.clientWidth);
    assert.ok(fits, `Server table overflow (${theme}, ${language}, ${width}px)`);
    if (width === 900) {
      const address = page.locator('.node-panel tbody .btn-ghost').first();
      await address.click();
      await address.getByText(demoProfile.nodes[0].server + ':443', { exact: true }).waitFor();
      assert.ok(await address.locator('span').evaluate(el => el.scrollWidth <= el.clientWidth), 'Revealed address is clipped');
      await address.click();
      await address.getByText('am***:443', { exact: true }).waitFor();
    }
    if (shots && width === 1040 && (language === 'en' || theme === 'dark')) {
      await page.mouse.move(0, 0);
      await page.screenshot({ animations: 'disabled', path: `${shots}/deffron-connection-${language}-${theme}-1040x700.png` });
    }
    await toggle.click();
  }
}

const issues = [];
let shots;
if (process.argv.includes('--screenshots')) {
  await mkdir('.artifacts/visual', { recursive: true });
  shots = await mkdtemp('.artifacts/visual/run-');
  console.log(shots);
}
const browser = await chromium.launch({ channel: 'chromium' });
try {
  const { output } = await build({ logLevel: 'error', build: { write: false } });
  const page = await browser.newPage();
  page.setDefaultTimeout(4000);
  page.on('requestfailed', req => {
    if (!req.failure()?.errorText.includes('ERR_ABORTED')) issues.push(req.url());
  });
  page.on('pageerror', err => issues.push(String(err)));
  page.on('console', msg => { if (msg.type() === 'error') issues.push(msg.text()); });
  page.on('response', res => { if (res.status() >= 400) issues.push(res.url()); });
  let settings = structuredClone(fixtures.settings);
  let checkResult = 'empty';
  await page.route('**/*', route => {
    const { origin, pathname } = new URL(route.request().url());
    if (origin === 'http://ui.test' && pathname === '/api/debug-bundle' && route.request().method() === 'GET') {
      return route.fulfill({ json: { bundle: '# MyVPN Safe Debug Bundle\n\n- State: disconnected\n- Service: idle\n- Recent errors: 0', copied: false } });
    }
    if (origin === 'http://ui.test' && pathname === '/api/check-config' && route.request().method() === 'POST') {
      return route.fulfill({ json: { result: checkResult, routes: 11, dns: 5 } });
    }
    if (origin === 'http://ui.test' && pathname === '/api/settings') {
      if (route.request().method() === 'POST') settings = route.request().postDataJSON();
      return route.fulfill({ json: settings });
    }
    if (origin === 'http://ui.test' && route.request().method() === 'GET') {
      if (pathname.startsWith('/api/')) {
        const json = fixtures[pathname.slice(5)];
        if (json) return route.fulfill({ json });
      }
      const file = output.find(f => f.fileName === (pathname.slice(1) || 'index.html'));
      if (file) {
        const contentType = { html: 'text/html', js: 'text/javascript', css: 'text/css', svg: 'image/svg+xml' }[file.fileName.split('.').pop()];
        return route.fulfill({ contentType, body: file.code ?? file.source });
      }
    }
    issues.push('Unexpected request ' + pathname);
    return route.abort();
  });
  await page.route('http://ui.test/api/profiles', route =>
    route.fulfill({ json: { profiles: [demoProfile] } }), { times: 1 });
  await page.goto('http://ui.test/');
  await page.getByText('Туннель отключён', { exact: true }).waitFor();
  assert.equal(await page.locator('html').getAttribute('data-brand'), 'deffron');
  assert.equal(await page.title(), clientName);
  assert.equal(await page.locator('.brand-wordmark').getAttribute('alt'), clientName);
  const author = page.getByRole('link', { name: 'by MaxDeffron', exact: true });
  assert.equal(await author.getAttribute('href'), 'https://github.com/MaxDeffron');
  await page.evaluate(() => { window.runtime = { BrowserOpenURL: url => { window.opened = url; } }; });
  await author.click();
  assert.equal(await page.evaluate(() => window.opened), 'https://github.com/MaxDeffron');

  for (const [width, height] of [[900, 600], [1040, 700], [1280, 720]]) {
    await page.setViewportSize({ width, height });
    for (const language of ['ru', 'en']) {
      await page.locator('.language-switch [lang=' + language + ']').click();
      assert.equal(await page.locator('html').getAttribute('lang'), language);
      const tabs = await page.locator('.nav-item').all();
      assert.equal(tabs.length, 7);
      for (const [index, tab] of tabs.entries()) {
        await tab.click();
        if (index === 0) await checkDeffronDashboard(page, language, width);
        if (index === 1) {
          await page.locator('main option[value="general"]').waitFor({ state: 'attached' });
        }
        if (index === 3) {
          await page.getByText(language === 'en' ? 'DPI · Gaming services' : 'DPI · Игровые сервисы').click();
          await page.getByText('example.org', { exact: true }).first().waitFor();
        }
        const text = await page.locator('body').innerText();
        assert.doesNotMatch(text, /Rocket League|Deadlock|\{\w+\}/i);
        if (language === 'en') assert.doesNotMatch(text.replaceAll('.рф', ''), /[а-яё]/i);
        const overflow = await page.locator('main, .sidebar, .statusbar, .topbar').evaluateAll(nodes =>
          nodes.filter(n => n.scrollWidth > n.clientWidth + 1).map(n => n.className)
        );
        if (overflow.length) issues.push([width, language, index, overflow]);
      }
    }
  }
  await page.getByText('DPI bypass', { exact: true }).click();
  await page.getByRole('button', { name: 'Add app', exact: true }).click();
  await page.getByText('Select apps', { exact: true }).waitFor();
  await page.getByRole('button', { name: 'Done', exact: true }).click();
  await page.locator('.nav-item').nth(4).click();
  const draft = page.locator('textarea');
  await draft.fill('Пример draft');
  await page.getByRole('button', { name: 'RU', exact: true }).click();
  assert.equal(await draft.inputValue(), 'Пример draft');
  await page.getByRole('button', { name: 'EN', exact: true }).click();
  await page.reload();
  await page.getByText('Tunnel disconnected', { exact: true }).waitFor();
  await page.setViewportSize({ width: 900, height: 600 });
  await page.locator('.language-switch [lang=en]').click();
  await page.evaluate(() => {
    window.runtime = { ClipboardSetText: async text => { window.copied = text; return true; } };
  });
  const dialog = page.getByRole('dialog');
  await page.getByRole('button', { name: 'Diagnostics', exact: true }).click();
  await dialog.waitFor();
  assert.equal(await page.evaluate(() => window.copied), undefined);
  const check = dialog.getByRole('button', { name: 'Check configuration' });
  await check.click();
  await dialog.getByText('Add a server in Subscriptions.').waitFor();
  checkResult = 'ok';
  await check.click();
  await dialog.getByText('Configuration passed').waitFor();
  await dialog.getByText(/11 routing rules, 5 DNS rules/).waitFor();
  assert.equal(await dialog.evaluate(d => d.scrollWidth > d.clientWidth || d.scrollHeight > d.clientHeight), false);
  assert.equal(await page.evaluate(() => window.copied), undefined);
  if (shots) {
    await page.mouse.move(0, 0);
    await page.screenshot({ animations: 'disabled', path: shots + '/diagnostics-en-900x600.png' });
  }
  await dialog.getByRole('button', { name: 'Copy', exact: true }).click();
  await dialog.getByText('Diagnostics copied to clipboard').waitFor();
  const copied = await page.evaluate(() => window.copied);
  assert.match(copied, /check=ok routes=11 dns=5/);
  assert.ok(copied.startsWith(clientName + ' v'));
  assert.match(copied, /MyVPN Safe Debug Bundle/);
  await page.keyboard.press('Escape');
  await dialog.waitFor({ state: 'detached' });
  await page.getByRole('button', { name: 'Emergency network reset' }).click();
  await dialog.getByRole('button', { name: 'Cancel' }).click();
  await dialog.waitFor({ state: 'detached' });
  await page.locator('.language-switch [lang=ru]').click();
  await page.getByRole('button', { name: 'Диагностика', exact: true }).click();
  checkResult = 'ports';
  await dialog.getByRole('button', { name: 'Проверить конфигурацию' }).click();
  await dialog.getByText('Порты локального прокси и API должны отличаться').waitFor();
  if (shots) {
    await page.screenshot({ animations: 'disabled', path: shots + '/diagnostics-ru-900x600.png' });
  }
  await dialog.getByRole('button', { name: 'Закрыть' }).click();
  await page.locator('.language-switch [lang=en]').click();
  // An inactive empty preset used to blank the entire Apps tab on saved profiles.
  const targets = [1, 2, 3].map(i => ({
    id: String(i), kind: 'exe', name: 'Demo ' + i, enabled: true, value: 'demo' + i,
  }));
  settings.per_app = {
    mode: 'blacklist', targets, active_preset_id: 'saved',
    presets: [
      { id: 'empty', name: 'Empty', mode: 'blacklist', targets: null },
      { id: 'saved', name: 'Saved', mode: 'blacklist', targets },
    ],
  };
  await page.reload();
  await page.locator('.nav-item').nth(2).click();
  const selector = page.locator('main select').filter({ has: page.locator('option[value="empty"]') });
  await page.getByText('Demo 3', { exact: true }).waitFor();
  assert.equal(await selector.locator('option[value="empty"]').innerText(), 'Empty (0)');
  await selector.selectOption('empty');
  await page.getByText('Demo 3', { exact: true }).waitFor({ state: 'detached' });
  assert.deepEqual(settings.per_app.targets, []);
  await selector.selectOption('saved');
  await page.getByText('Demo 3', { exact: true }).waitFor();
  assert.deepEqual(settings.per_app.targets, targets);
  await checkWindowAndDNS(page);
  await checkExternalIP(page, settings);
  await page.close();
  console.log(clientName, 'RU + EN, seven tabs, three window sizes');
  assert.deepEqual(issues, []);
} finally {
  await browser.close();
}
