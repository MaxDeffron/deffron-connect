// Exercise production bundles without starting the VPN or contacting any servers.
import { mkdir, mkdtemp } from 'node:fs/promises';
import assert from 'node:assert/strict';
import { build } from 'vite';
import { chromium } from 'playwright';

const fixtures = {
  status: { state: 'disconnected', kill_switch_active: false, failover: { state: 'idle', sequence: 0 }, selected_node_tag: 'auto', dpi: { available: true }, traffic: {}, service: {}, openvpn: {} },
  settings: {
    kill_switch: true,
    failover: { mode: 'smart', notify: true, background_checks: false, auto_return: false, priority: {} },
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

async function checkWindowClose(page, saves) {
  const before = saves.length;
  await page.addInitScript(() => {
    window.events = [];
    const listeners = {};
    window.runtime = {
      EventsEmit: (...args) => window.events.push(args),
      EventsOn: (key, fn) => { listeners[key] = fn; return () => delete listeners[key]; },
    };
    window.closePrompt = (failed = false) => listeners['window:ask'](failed);
  });
  const mode = page.getByRole('combobox', { name: 'When closing the window' });
  const dialog = page.getByRole('dialog');
  const lastEvent = () => page.evaluate(() => window.events.at(-1));
  const savedMode = () => page.evaluate(() => localStorage.getItem('myvpn-window-close'));
  const reloadSettings = async expected => {
    await page.reload();
    await page.locator('.nav-item').last().click();
    assert.equal(await mode.inputValue(), expected);
    assert.deepEqual(await lastEvent(), ['window:configure', expected, 'en']);
  };
  const showPrompt = async (failed = false) => {
    await page.evaluate(failed => window.closePrompt(failed), failed);
    await dialog.waitFor();
    assert.ok(await dialog.evaluate(d => d.scrollWidth <= d.clientWidth && d.scrollHeight <= d.clientHeight));
  };

  await reloadSettings('ask');
  assert.equal(await savedMode(), null);
  await page.getByText(/The icon stays in the system tray until you quit/).scrollIntoViewIfNeeded();
  if (shots) await page.screenshot({ animations: 'disabled', path: shots + '/tray-settings-en-900x600.png' });
  await showPrompt();
  await dialog.getByText('Close the window?').waitFor();
  if (shots) await page.screenshot({ animations: 'disabled', path: shots + '/tray-choice-en-900x600.png' });
  await page.keyboard.press('Escape');
  await dialog.waitFor({ state: 'detached' });

  await page.locator('.language-switch [lang=ru]').click();
  await page.getByText(/Значок остаётся в трее до выхода из приложения/).scrollIntoViewIfNeeded();
  assert.deepEqual(await lastEvent(), ['window:configure', 'ask', 'ru']);
  if (shots) await page.screenshot({ animations: 'disabled', path: shots + '/tray-settings-ru-900x600.png' });
  await showPrompt();
  await dialog.getByText('Закрыть окно?').waitFor();
  if (shots) await page.screenshot({ animations: 'disabled', path: shots + '/tray-choice-ru-900x600.png' });
  await dialog.getByRole('button', { name: 'Отмена' }).click();
  await dialog.waitFor({ state: 'detached' });
  assert.ok(await page.evaluate(() => !window.events.some(e => e[0] === 'window:choice')));

  // A one-time decision must not replace the default or a saved preference.
  await page.locator('.language-switch [lang=en]').click();
  await showPrompt();
  await dialog.getByRole('button', { name: 'Minimize to tray' }).click();
  assert.deepEqual(await lastEvent(), ['window:choice', 'tray']);
  assert.equal(await savedMode(), null);
  await page.evaluate(() => localStorage.setItem('myvpn-window-close', 'invalid'));
  await reloadSettings('ask');
  for (const choice of ['exit', 'ask', 'tray']) {
    await mode.selectOption(choice);
    assert.equal(await savedMode(), choice);
    assert.deepEqual(await lastEvent(), ['window:configure', choice, 'en']);
    await reloadSettings(choice);
  }

  await showPrompt(true);
  await dialog.getByText('Tray icon unavailable').waitFor();
  await dialog.getByRole('button', { name: 'Cancel' }).click();
  await dialog.waitFor({ state: 'detached' });
  assert.deepEqual(await lastEvent(), ['window:configure', 'tray', 'en']);
  await showPrompt(true);
  await dialog.getByRole('button', { name: 'Minimize to tray' }).click();
  assert.deepEqual(await lastEvent(), ['window:choice', 'tray']);
  await showPrompt(true);
  await dialog.getByRole('button', { name: 'Quit' }).click();
  assert.deepEqual(await lastEvent(), ['window:choice', 'exit']);
  assert.equal(await savedMode(), 'tray');
  assert.equal(saves.length, before);
}

async function checkDNS(page) {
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

async function checkSettingsDrafts(page, settings, saves) {
  const checkbox = name => page.getByRole('checkbox', { name, exact: true });
  const toggle = name => checkbox(name).locator('..').click();
  const port = page.getByRole('spinbutton', { name: 'Local proxy port' });
  const mtu = page.getByRole('spinbutton', { name: 'TUN interface MTU' });
  const strict = checkbox('Strict routing');
  const save = page.getByRole('button', { name: 'Save settings' });
  const draftDomains = page.getByPlaceholder('corp.example.com, intranet.example.com');
  const startup = 'Open the app at Windows sign-in';
  const service = 'Start the service with Windows';
  const settingsTab = page.locator('.nav-item').last();

  settings.strict_route = true;
  settings.per_app = structuredClone(fixtures.settings.per_app);
  await page.reload();
  await settingsTab.click();
  assert.equal(await port.inputValue(), '20808');
  await port.fill('21671');
  await toggle('OpenVPN compatibility');
  await draftDomains.fill('internal.test, project.test');
  settings.direct_ru = true; // Another operation changed an untouched setting.
  await toggle(startup);
  await page.getByText('App startup enabled').waitFor();
  assert.deepEqual(saves.at(-1), { launch_on_startup: true });
  assert.equal(settings.mixed_port, 20808);
  assert.equal(settings.openvpn.enabled, false);
  assert.equal(await port.inputValue(), '21671');
  assert.equal(await draftDomains.inputValue(), 'internal.test, project.test');
  assert.ok(await checkbox('Direct .ru and Russian routes').isChecked());

  await toggle(service);
  await page.getByText(/will start with/).waitFor();
  assert.deepEqual(saves.at(-1), { service_autostart: true });
  assert.equal(await port.inputValue(), '21671');
  for (const bad of ['', '1', '20808.5', '65536', '29090']) {
    await port.fill(bad);
    assert.equal(await port.getAttribute('aria-invalid'), 'true');
    assert.ok(await save.isDisabled());
  }
  await port.fill('21671');
  await save.click();
  await page.getByText('Settings saved').waitFor();
  assert.deepEqual(saves.at(-1), {
    mixed_port: 21671,
    openvpn: { enabled: true, custom_domains: ['internal.test', 'project.test'] },
  });
  await page.reload();
  await settingsTab.click();
  assert.equal(await port.inputValue(), '21671');
  assert.ok(await checkbox(startup).isChecked());
  assert.equal(await draftDomains.inputValue(), 'internal.test, project.test');
  await toggle('OpenVPN compatibility');
  await save.click();
  await page.getByText('Settings saved').waitFor();
  assert.deepEqual(saves.at(-1), { openvpn: { enabled: false } });
  assert.ok(await strict.isEnabled());

  await page.locator('.nav-item').first().click();
  await page.getByRole('combobox', { name: 'Network mode' }).selectOption('system_proxy');
  const scope = page.getByText(/Rules apply only to traffic/);
  await scope.waitFor();
  assert.deepEqual(saves.at(-1), { mode: 'system_proxy' });
  assert.doesNotMatch(await page.locator('body').innerText(), /entire (PC|Mac)/i);
  if (shots) await page.screenshot({ animations: 'disabled', path: shots + '/proxy-scope-en-900x600.png' });
  await settingsTab.click();
  assert.ok(await scope.isVisible());
  assert.ok(await strict.isDisabled());
  assert.ok(await mtu.isDisabled());
  assert.ok(await checkbox('Kill Switch').isDisabled());
  assert.equal(await checkbox('Kill Switch').isChecked(), false);
  assert.equal(settings.kill_switch, true);
  assert.ok(await port.isEnabled());
  assert.ok(settings.strict_route);
  settings.mode = 'tun';
}

async function checkAppRouting(page, settings, saves) {
  const apps = page.locator('.nav-item').nth(2);
  const connections = page.locator('.nav-item').nth(-2);
  const add = page.getByRole('button', { name: 'Add app', exact: true });
  const picker = page.getByRole('dialog', { name: 'Select apps' });
  const prior = [true, false].map((enabled, i) => ({
    id: String(i), name: 'Existing ' + i, value: 'existing' + i, kind: 'exe', enabled,
  }));
  const modes = { global: 'No app filter', whitelist: 'Only selected apps use VPN', blacklist: 'Selected apps bypass VPN' };
  fixtures['perapp/scan'].apps = [{ kind: 'exe', value: 'picked', name: 'Picked app', category: 'installed' }];
  fixtures.connections.connections = [{ id: '1', process: 'worker', network: 'tcp', chains: ['direct'] }];

  for (const [mode, label] of Object.entries(modes)) {
    const original = { id: 'saved', name: 'Saved', mode: mode === 'global' ? 'whitelist' : mode, targets: prior };
    const other = { id: 'another', name: 'Another', mode: 'blacklist', targets: [] };
    settings.per_app = { mode, targets: prior, active_preset_id: 'saved', presets: [original, other] };
    const before = saves.length;
    await page.reload();
    await page.locator('.nav-item').nth(1).click();
    if (mode === 'blacklist') {
      await page.getByText('Active VPN exclusions (1)').waitFor();
      await page.getByRole('row').filter({ hasText: 'Existing 1' }).getByText('Off').waitFor();
    } else {
      assert.equal(await add.count(), 0);
      await page.getByRole('button', { name: 'Manage apps' }).click();
      assert.equal(await page.getByRole('button', { name: label }).getAttribute('aria-pressed'), 'true');
    }
    assert.equal(saves.length, before);
    await add.click();
    const row = picker.getByRole('row').filter({ hasText: 'Picked app' });
    await row.getByRole('button', { name: 'Add', exact: true }).click();
    await row.getByText('Added', { exact: true }).waitFor();
    await picker.getByRole('button', { name: 'Done' }).click();
    assert.equal(saves.length, before + 1);
    assert.deepEqual(Object.keys(saves.at(-1)), ['per_app']);
    assert.equal(settings.per_app.mode, mode);
    assert.deepEqual(settings.per_app.targets.slice(0, 2), prior);
    assert.deepEqual(settings.per_app.presets[1], other);
    if (mode === 'global') assert.deepEqual(settings.per_app.presets[0], original);
    else assert.equal(settings.per_app.presets[0].targets.length, 3);

    await connections.click();
    await page.getByRole('button', { name: '.exe', exact: true }).click();
    await page.getByText(/worker.*(?:added to|Choose a mode)/).waitFor();
    assert.equal(saves.length, before + 2);
    assert.deepEqual(settings.per_app.targets.map(t => t.value), ['existing0', 'existing1', 'picked', 'worker']);
    assert.equal(settings.per_app.mode, mode);
    assert.deepEqual(settings.per_app.presets[1], other);
    if (mode === 'global') assert.deepEqual(settings.per_app.presets[0], original);
    else assert.equal(settings.per_app.presets[0].targets.length, 4);

    await page.reload();
    await apps.click();
    assert.equal(await page.getByRole('button', { name: label }).getAttribute('aria-pressed'), 'true');
    assert.equal(await page.locator('tbody tr').count(), 4);
    assert.equal(await page.getByRole('checkbox', { name: 'Existing 1' }).isChecked(), false);
    if (mode === 'global') {
      assert.equal(settings.per_app.active_preset_id, '');
      await page.getByRole('button', { name: modes.blacklist }).click();
      await page.getByRole('button', { name: modes.blacklist, pressed: true }).waitFor();
      assert.deepEqual(settings.per_app.targets.map(t => t.value), ['existing0', 'existing1', 'picked', 'worker']);
      assert.deepEqual(settings.per_app.presets[0], original);
    }
    if (mode === 'whitelist') {
      const saved = structuredClone(settings.per_app.presets[0]);
      await page.getByRole('button', { name: modes.blacklist }).click();
      await page.getByText(/The new mode starts with an empty list/).waitFor();
      assert.deepEqual(settings.per_app.presets[0], saved);
      assert.deepEqual(settings.per_app.targets, []);
      assert.equal(settings.per_app.active_preset_id, '');
      await page.reload();
      await apps.click();
      await page.getByRole('combobox', { name: 'Preset' }).selectOption('saved');
      await page.getByText('Picked app', { exact: true }).waitFor();
      assert.equal(settings.per_app.mode, 'whitelist');
      assert.deepEqual(settings.per_app.targets, saved.targets);
    }
  }
  fixtures.connections.connections = [];
  fixtures['perapp/scan'].apps = [];
}

async function checkNodeClicks(page) {
  const status = { ...fixtures.status, active_profile_id: 'demo' };
  const calls = [];
  let release;
  const held = new Promise(resolve => { release = resolve; });
  const handle = async route => {
    const req = route.request();
    switch (new URL(req.url()).pathname) {
      case '/api/profiles': return route.fulfill({ json: { profiles: [demoProfile] } });
      case '/api/status': return route.fulfill({ json: status });
      case '/api/nodes/select':
        calls.push(req.postDataJSON().node_tag);
        await held;
        status.selected_node_tag = req.postDataJSON().node_tag;
        return route.fulfill({ json: { ok: true } });
      case '/api/connect':
        calls.push('connect');
        status.state = 'connected';
        return route.fulfill({ json: status });
      case '/api/ip': return route.fulfill({ json: { ip: '203.0.113.8', via_vpn: true } });
      default: return route.fallback();
    }
  };

  await page.route('http://ui.test/api/**', handle);
  await page.reload();
  const nodes = page.locator('.node-name');
  const select = page.waitForRequest('**/api/nodes/select');
  await nodes.first().dblclick();
  await select;
  assert.deepEqual(calls, ['Amsterdam']);
  release();
  const connected = page.getByRole('button', { name: 'Disconnect', exact: true });
  await connected.waitFor();
  assert.deepEqual(calls, ['Amsterdam', 'connect']);
  await nodes.first().dblclick();
  await nodes.nth(1).dblclick();
  await page.locator('.server-tag').getByText('Frankfurt', { exact: true }).waitFor();
  await connected.waitFor();
  assert.deepEqual(calls, ['Amsterdam', 'connect', 'Frankfurt']);
  await page.getByText('Automatic server selection').dblclick();
  await page.locator('.server-tag').getByText('Automatic', { exact: true }).waitFor();
  await connected.waitFor();
  assert.deepEqual(calls, ['Amsterdam', 'connect', 'Frankfurt', 'auto']);
  await page.unroute('http://ui.test/api/**', handle);
}

async function checkProtection(page, settings, saves) {
  const status = { ...fixtures.status, state: 'connected', active_profile_id: 'demo',
    selected_node_tag: 'Amsterdam', current_resolved: 'Amsterdam', kill_switch_active: true,
    service: { installed: true, running: true } };
  const other = {
    ...demoProfile, id: 'second', name: 'Other profile',
    nodes: ['Berlin', 'Amsterdam', 'Amsterdam', 'auto'].map((tag, i) => ({ ...demoProfile.nodes[0], id: String(i), tag })),
  };
  const actions = [];
  const handle = async route => {
    const req = route.request();
    const { pathname } = new URL(req.url());
    if (pathname === '/api/status') return route.fulfill({ json: status });
    if (pathname === '/api/profiles') return route.fulfill({ json: { profiles: [demoProfile, other] } });
    if (pathname === '/api/nodes/select') {
      actions.push(req.postDataJSON().node_tag);
      status.current_resolved = status.selected_node_tag = req.postDataJSON().node_tag;
      status.failover = { state: 'idle', sequence: status.failover.sequence };
      return route.fulfill({ json: { ok: true } });
    }
    if (pathname === '/api/connect' || pathname === '/api/disconnect') {
      actions.push(pathname);
      const connect = pathname === '/api/connect';
      Object.assign(status, {
        state: connect ? 'connected' : 'disconnected', kill_switch_active: connect,
        last_error: '', failover: { state: 'idle', sequence: status.failover.sequence },
      });
      return route.fulfill({ json: status });
    }
    return route.fallback();
  };
  await page.route('http://ui.test/api/**', handle);
  const update = async patch => {
    Object.assign(status, patch);
    await page.clock.fastForward(1250);
  };
  const checkbox = name => page.getByRole('checkbox', { name, exact: true });
  const toggle = name => checkbox(name).locator('..').click();
  const saved = page.getByText('Settings saved', { exact: true });
  const save = async () => {
    await page.getByRole('button', { name: 'Save settings' }).click();
    await saved.waitFor();
    await page.clock.fastForward(5000);
    await saved.waitFor({ state: 'detached' });
  };
  const settingsTab = page.locator('.nav-item').last();
  const dashboard = page.locator('.nav-item').first();
  const mode = page.getByRole('combobox', { name: 'Server failover' });
  const add = page.getByRole('combobox', { name: 'Add server to list' });
  const order = page.locator('.priority-list li .priority-name');
  const summary = page.locator('.tunnel-summary');
  const preferred = page.locator('.node-name').first();
  const exitCheck = page.getByRole('button', { name: 'Check VPN exit IP' });
  const unavailable = page.getByRole('button', { name: 'IP check unavailable', disabled: true });
  const toggleNames = ['Background checks', 'Auto-return', 'Switch notifications'];
  const screenshot = async name => {
    assert.ok(await page.locator('main, .statusbar, .topbar').evaluateAll(els =>
      els.every(n => n.scrollWidth <= n.clientWidth + 1 && n.clientHeight > 0)));
    if (!shots) return;
    await page.mouse.move(0, 0);
    await page.screenshot({ animations: 'disabled', path: shots + '/' + name + '-900x600.png' });
  };

  settings.failover.priority = { second: ['Berlin', 'Berlin', 'Old server', 'auto'] };
  await page.reload();
  await summary.getByText('Kill Switch').waitFor();
  await exitCheck.waitFor();
  await page.clock.fastForward(60000); // Unexpected IP checks and subscription pings fail the mock.
  assert.doesNotMatch(await page.locator('main').innerText(), /URLTEST|select by latency/i);
  await settingsTab.click();
  assert.equal(await mode.inputValue(), 'smart');
  assert.equal(await checkbox('Kill Switch').isChecked(), true);
  assert.deepEqual(await Promise.all(toggleNames.map(name => checkbox(name).isChecked())), [false, false, true]);
  await toggle('OpenVPN compatibility');
  await page.getByText(/unrecognized work VPN adapter/).waitFor();
  await toggle('Kill Switch');
  assert.equal(await page.getByText(/unrecognized work VPN adapter/).count(), 0);
  await save();
  assert.deepEqual(saves.at(-1), { kill_switch: false, openvpn: { enabled: true } });
  await toggle('OpenVPN compatibility');
  await toggle('Kill Switch');
  await save();

  await mode.selectOption('manual');
  for (const name of toggleNames) assert.ok(await checkbox(name).isDisabled());
  await mode.selectOption('same_country');
  await page.getByText(/available server in the same country/).waitFor();
  await mode.selectOption('priority');
  await page.getByText(/Empty list/).waitFor();
  assert.equal(await add.locator('option[value="Berlin"]').count(), 0);
  for (const tag of ['Paris', 'Stockholm', 'Warsaw']) await add.selectOption(tag);
  assert.equal(await add.locator('option[value="Paris"]').count(), 0);
  await page.getByRole('button', { name: 'Move “Stockholm” up' }).click();
  await page.getByRole('button', { name: 'Move “Paris” down' }).click();
  assert.deepEqual(await order.allTextContents(), ['Stockholm', 'Warsaw', 'Paris']);
  await page.getByRole('button', { name: 'Remove “Warsaw”' }).click();
  await screenshot('priority-en');

  // Polling can change the active profile without discarding or copying draft tags.
  await update({ active_profile_id: 'second' });
  await page.locator('.priority-list').getByText('Other profile').waitFor();
  assert.deepEqual(await order.allTextContents(), ['Berlin', 'Old server']);
  await page.getByText('Unavailable in profile').waitFor();
  assert.deepEqual(await add.locator('option').allTextContents(), ['Add server…', 'Amsterdam']);
  await update({ active_profile_id: 'unknown' });
  await page.getByText('Activate a profile in Subscriptions.').waitFor();
  assert.equal(await add.count(), 0);
  await update({ active_profile_id: 'demo' });
  await page.locator('.priority-list').getByText('Europe').waitFor();
  assert.deepEqual(await order.allTextContents(), ['Stockholm', 'Paris']);
  for (const name of toggleNames) await toggle(name);
  await save();
  assert.deepEqual(saves.at(-1), { failover: {
    mode: 'priority', priority: { demo: ['Stockholm', 'Paris'] }, background_checks: true, auto_return: true, notify: false,
  } });
  assert.deepEqual(actions, []);
  assert.equal(settings.failover.priority.second[0], 'Berlin');
  for (const tag of ['Stockholm', 'Paris']) await page.getByRole('button', { name: 'Remove “' + tag + '”' }).click();
  await save();
  assert.deepEqual(saves.at(-1), { failover: { priority: { demo: [] } } });

  await dashboard.click();
  const first = { from: 'Amsterdam', to: 'Frankfurt', state: 'switched', sequence: 1 };
  const changed = page.getByText(/Automatically switched from/);
  await update({ current_resolved: 'Frankfurt', failover: first });
  await summary.getByText('Frankfurt').waitFor();
  assert.equal(await changed.count(), 0);
  await page.clock.fastForward(60000);
  assert.equal(await changed.count(), 0);
  await settingsTab.click();
  await mode.selectOption('smart');
  for (const name of toggleNames) await toggle(name);
  await save();
  await dashboard.click();
  assert.equal(await changed.count(), 0);
  await summary.getByText('Preferred server is “Amsterdam”').waitFor();
  await page.locator('tr.row-selected').getByText('Preferred', { exact: true }).waitFor();
  await page.locator('tr').filter({ hasText: 'Frankfurt' }).getByText('Active', { exact: true }).waitFor();
  await preferred.click();
  await summary.getByText('Amsterdam').waitFor();
  assert.deepEqual(actions, ['Amsterdam']);

  for (const [state, label] of [['checking', 'Checking server…'], ['switching', 'Switching servers…'], ['waiting', 'Waiting for a server']]) {
    await update({ failover: { state, sequence: 1 } });
    await summary.getByText(label).waitFor();
    if (state !== 'checking') {
      await unavailable.waitFor();
      assert.equal(await page.locator('.statusbar .status-dot.online').count(), 0);
    }
  }
  await preferred.click();
  await exitCheck.waitFor();
  assert.deepEqual(actions, ['Amsterdam', 'Amsterdam']);
  await update({ current_resolved: '', failover: { ...first, sequence: 2 } });
  await changed.waitFor();
  await summary.getByText('Frankfurt').waitFor();
  await screenshot('switched-en');
  await page.clock.fastForward(5000);
  await update({});
  assert.equal(await changed.count(), 0);
  await update({ active_profile_id: 'second', current_resolved: 'Berlin', failover: { ...first, to: 'Berlin', sequence: 3 } });
  await summary.getByText('Berlin').waitFor();
  assert.equal(await changed.count(), 0);
  await update({ active_profile_id: 'demo', selected_node_tag: 'auto', current_resolved: 'auto (Frankfurt)', failover: first });
  await summary.getByText('Preferred server is “Automatic”').waitFor();
  await page.locator('tr').filter({ hasText: 'Frankfurt' }).getByText('Active', { exact: true }).waitFor();

  const failure = { state: 'error', failover: { state: 'idle', sequence: 3 },
    kill_switch_active: true, last_error: 'Ядро VPN остановлено: exit status 1' };
  await update(failure);
  await page.getByRole('alert').filter({ hasText: /blocking VPN traffic/ }).waitFor();
  await summary.getByText('VPN traffic blocked').waitFor();
  await unavailable.waitFor();
  assert.equal(await page.locator('.statusbar .status-dot.online').count(), 0);
  await settingsTab.click();
  await page.getByRole('button', { name: 'Open connection' }).click();
  await page.getByRole('button', { name: 'Emergency network reset' }).click();
  await page.getByRole('dialog').getByText(/Reset also releases Kill Switch/).waitFor();
  await page.getByRole('button', { name: 'Cancel' }).click();
  await page.locator('.language-switch [lang=ru]').click();
  await screenshot('blocked-ru');
  await page.locator('.language-switch [lang=en]').click();
  await page.getByRole('button', { name: 'Retry connection' }).click();
  await exitCheck.waitFor();
  assert.equal(actions.at(-1), '/api/connect');
  await update(failure);
  const unblock = page.getByRole('button', { name: 'Disconnect and unblock' });
  await unblock.waitFor();
  await unblock.click();
  await page.getByText('Traffic unblocked').waitFor();
  await page.getByRole('button', { name: 'Check network IP' }).waitFor();
  assert.deepEqual(actions, ['Amsterdam', 'Amsterdam', '/api/connect', '/api/disconnect']);
  assert.equal(await page.getByRole('alert').count(), 0);
  // A service timeout cannot confirm the guard or the VPN path. Keep disconnect available.
  await update({ state: 'connected', kill_switch_active: true, kill_switch_unknown: true });
  await summary.getByText('Kill Switch status unknown').waitFor();
  await page.getByRole('alert').filter({ hasText: /Traffic may be blocked/ }).waitFor();
  await unavailable.waitFor();
  assert.ok(await unblock.isEnabled());
  await update({ state: 'error', kill_switch_active: false, last_error: 'Сначала снимите блокировку Kill Switch' });
  await page.getByText(/Use Disconnect and unblock to release/).waitFor();
  await page.getByRole('button', { name: 'Retry connection' }).waitFor();
  await unblock.click();
  await page.getByRole('status').getByText('Kill Switch status unknown').waitFor();
  assert.equal(actions.at(-1), '/api/disconnect');
  await unavailable.waitFor();
  await update({ kill_switch_unknown: false });
  await page.getByRole('button', { name: 'Check network IP' }).waitFor();

  settings.mode = 'tun_and_proxy';
  settings.kill_switch = false;
  Object.assign(status, failure);
  await page.reload();
  await page.getByText(/Use Disconnect and unblock to restore access/).waitFor();
  await settingsTab.click();
  assert.ok(await checkbox('Kill Switch').isEnabled());
  assert.equal(await checkbox('Kill Switch').isChecked(), false);
  settings.mode = 'tun';
  settings.kill_switch = true;
  await page.unroute('http://ui.test/api/**', handle);
}

async function checkOpenVPN(page, settings, saves) {
  const previous = structuredClone(settings.openvpn);
  const before = saves.length;
  const info = {
    enabled: true, adapter_up: true, interface_name: 'WorkVPN', driver: 'dco',
    routes_count: 5, dns_count: 2, domains_count: 0, guard_state: 'no_dns',
    dns_servers: ['192.0.2.53'], dns_suffixes: ['work.test'],
  };
  const status = { ...fixtures.status, state: 'connected', kill_switch_active: true, openvpn: info };
  const handle = route => route.fulfill({ json: status });
  await page.route('http://ui.test/api/status', handle);
  settings.openvpn.enabled = true;
  const dashboard = page.locator('.nav-item').first();
  const settingsTab = page.locator('.nav-item').last();
  const warning = page.locator('.network-warnings [role=status]');
  const panel = page.locator('#openvpn-settings');
  const diagnostics = panel.locator('.openvpn-diagnostics');
  const reload = async () => {
    await page.reload();
    await page.locator('.tunnel-summary').waitFor();
  };
  const update = async patch => {
    Object.assign(info, patch);
    await page.clock.fastForward(1250);
  };
  const screenshot = async name => {
    assert.ok(await page.locator('main, .statusbar, .network-warnings, #openvpn-settings').evaluateAll(elements =>
      elements.every(el => el.scrollWidth <= el.clientWidth + 1 && el.clientHeight > 0)));
    if (shots) await page.screenshot({ animations: 'disabled', path: shots + '/openvpn-' + name + '-900x600.png' });
  };
  await page.setViewportSize({ width: 900, height: 600 });
  await reload();
  await warning.getByText(/confirm OpenVPN DNS servers/).waitFor();
  await screenshot('warning-en');
  await warning.getByRole('button', { name: 'OpenVPN settings' }).click();
  await panel.locator(':scope:focus').waitFor();
  await diagnostics.getByText('DCO').waitFor();
  await diagnostics.getByText('DNS servers · 2').waitFor();
  await diagnostics.getByText(/add its hostname/).waitFor();
  assert.doesNotMatch(await diagnostics.innerText(), /192\.0\.2\.53|work\.test|[а-яё]/i);
  await update({ dns_count: 0 });
  await diagnostics.getByText(/No work DNS servers/).waitFor();
  assert.equal(await diagnostics.getByText(/add its hostname/).count(), 0);
  const domains = panel.getByRole('textbox', { name: /Work domains/ });
  await domains.fill('portal.work.test');
  await update({ guard_state: 'updating' });
  await diagnostics.getByText(/updating Kill Switch rules/).waitFor();
  await update({ driver: 'tap', guard_state: 'ready', guard_routes: 3, guard_dns: 1, dns_count: 2, domains_count: 2 });
  await diagnostics.getByText('Kill Switch rules installed.').waitFor();
  await diagnostics.getByText('Allowed subnets · 3').waitFor();
  await diagnostics.getByText('Allowed DNS servers · 1').waitFor();
  assert.equal(await domains.inputValue(), 'portal.work.test');
  await page.locator('.language-switch [lang=ru]').click();
  await diagnostics.getByText('TAP').waitFor();
  await diagnostics.getByText('Правила Kill Switch установлены.').waitFor();
  await screenshot('ready-ru');
  await dashboard.click();
  assert.equal(await warning.count(), 0);
  await update({ guard_state: 'no_routes' });
  await warning.getByText(/не подтвердил рабочие подсети/).waitFor();
  await page.locator('.language-switch [lang=en]').click();
  await update({ guard_state: 'unsupported', driver: 'other' });
  await warning.getByText(/select a compatible OpenVPN adapter/).waitFor();
  await update({ guard_state: 'unknown' });
  await warning.getByText(/confirm Kill Switch rules/).waitFor();
  await update({ guard_state: 'updating' });
  await warning.waitFor({ state: 'detached' });
  await update({ guard_state: 'waiting', adapter_up: false });
  await page.getByText('Waiting for OpenVPN…').waitFor();
  await settingsTab.click();
  await panel.getByText('Waiting for adapter…').waitFor();
  assert.equal(await diagnostics.count(), 0);
  await update({ guard_state: 'unsupported' });
  await diagnostics.getByText(/select a compatible OpenVPN adapter/).waitFor();
  assert.equal(await diagnostics.locator('.badge').count(), 0);
  // Stale or absent filter status must not produce warnings outside a live TUN session.
  for (const [mode, state, enabled, up, guard, killSwitch = true] of [
    ['tun', 'disconnected', true, true, 'no_dns'],
    ['system_proxy', 'connected', true, true, 'no_dns'],
    ['tun_and_proxy', 'connected', true, true, 'no_dns', false],
    ['tun', 'connected', false, true, 'no_dns'],
    ['tun', 'connected', true, false, 'unsupported'],
    ['tun', 'connected', true, true, undefined],
  ]) {
    settings.mode = mode;
    settings.kill_switch = killSwitch;
    settings.openvpn.enabled = enabled;
    status.state = state;
    Object.assign(info, { adapter_up: up, guard_state: guard });
    await reload();
    assert.equal(await warning.count(), 0);
  }
  settings.openvpn = previous;
  assert.equal(saves.length, before);
  await page.unroute('http://ui.test/api/status', handle);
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

  const updateStatus = async patch => {
    Object.assign(status, patch);
    await page.clock.fastForward(1250);
  };
  const unavailable = page.getByRole('button', { name: 'IP check unavailable', disabled: true });
  const refresh = page.getByTitle('Refresh public IP');
  const retry = page.getByRole('button', { name: /VPN exit IP.*Check failed. Retry/ });
  const masked = page.getByText('20*.***.***.*** · NL', { exact: true });
  const waitForCheck = async () => {
    const check = page.getByRole('button', { name: 'Check VPN exit IP' });
    await check.waitFor();
    assert.doesNotMatch(await page.locator('main').innerText(), /203\.0\.113|198\.51\.100/);
    const count = checks.length;
    await page.clock.fastForward(10000);
    assert.equal(checks.length, count);
    await check.click();
  };

  await page.reload();
  const manual = page.getByRole('button', { name: 'Check network IP' });
  await manual.waitFor();
  await page.clock.fastForward(2000);
  assert.deepEqual(checks, []);
  await manual.click();
  await page.getByRole('button', { name: /Network IP.*19\*.*US/ }).click();
  await page.getByText(direct.ip + ' · US').waitFor();

  // Hold a direct result across a connection change. It must never replace the VPN exit IP.
  let finishDirect;
  answer = new Promise(resolve => { finishDirect = resolve; });
  const delayed = page.waitForRequest('**/api/ip?via=direct');
  await refresh.click();
  await delayed;
  await updateStatus({ state: 'connecting' });
  await unavailable.waitFor();
  assert.ok(await refresh.isDisabled());
  answer = vpn;
  await updateStatus({ state: 'connected', started_at: '2026-01-01T00:00:15Z', current_resolved: 'South' });
  await waitForCheck();
  await masked.waitFor();
  finishDirect(direct);
  const vpnButton = page.getByRole('button', { name: /VPN exit IP.*NL/ });
  assert.equal(await vpnButton.getAttribute('aria-pressed'), 'false');
  assert.match(await vpnButton.getAttribute('title'), /Show IP.*Apps.*different IP/);
  await page.locator('.language-switch [lang=ru]').click();
  await page.getByRole('button', { name: /Выходной IP VPN.*NL/ }).waitFor();
  assert.ok(await page.locator('main').evaluate(n => n.scrollWidth <= n.clientWidth));
  if (shots) {
    await page.mouse.move(0, 0);
    await page.screenshot({ animations: 'disabled', path: shots + '/vpn-ip-ru-900x600.png' });
  }
  await page.locator('.language-switch [lang=en]').click();
  await masked.click();
  await page.getByText(vpn.ip + ' · NL').waitFor();

  // Automatic failover, a restart on the same node and a profile change all need fresh checks.
  for (const change of [{ current_resolved: 'East' }, { started_at: '2026-01-01T00:00:30Z' }, { active_profile_id: 'second' }]) {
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
  await page.getByText('Connection error', { exact: true }).waitFor();
  await unavailable.waitFor();
  await updateStatus({ state: 'disconnected' });
  await manual.waitFor();
  answer = vpn;
  await manual.click();
  await page.getByRole('button', { name: /Network IP.*Check failed. Retry/ }).waitFor();
  await updateStatus({ state: 'connected', core_warning: 'Не удалось проверить состояние ядра VPN' });
  await page.locator('.tunnel-panel').getByText('VPN status unknown').waitFor();
  await unavailable.waitFor();
  await page.getByRole('button', { name: 'Disconnect', exact: true }).waitFor();
  assert.equal(await page.locator('.tunnel-panel .status-dot.online').count(), 0);
  const recovery = page.getByText(/Crash recovery.*Restored the previous Windows proxy settings.*Cleared records/);
  await updateStatus({
    core_warning: '',
    proxy_warning: 'Не удалось включить системный прокси: E123',
    self_heal_triggered: 'Восстановлены прежние настройки прокси Windows; Очищены записи завершённого сеанса VPN',
  });
  const proxyWarning = page.getByRole('alert').filter({ hasText: 'Could not enable the system proxy: E123' });
  await proxyWarning.waitFor();
  await waitForCheck();
  await masked.waitFor();
  await recovery.locator('..').getByRole('button', { name: 'Close' }).click();
  await updateStatus({});
  await page.clock.fastForward(5000);
  assert.equal(await recovery.count(), 0);
  assert.ok(await proxyWarning.isVisible());
  await updateStatus({ state: 'error', proxy_warning: '', last_error: 'Ядро VPN остановлено: exit status 1' });
  await page.getByText('The VPN core stopped: exit status 1').waitFor();
  await unavailable.waitFor();
  assert.equal(await proxyWarning.count(), 0);
  await updateStatus({ last_error: 'сервер подписки вернул HTTP 404 (профиль demo)' });
  await page.getByText('Subscription server returned HTTP 404 (profile demo)').waitFor();
  await page.locator('.language-switch [lang=ru]').click();
  await page.getByText('сервер подписки вернул HTTP 404 (профиль demo)').waitFor();
  await page.locator('.language-switch [lang=en]').click();
  settings.dry_run_mode = true;
  await page.reload();
  await unavailable.waitFor();
  await page.clock.fastForward(2000);
  assert.deepEqual(checks, ['POST direct', 'POST direct', ...Array(7).fill('POST vpn'), 'POST direct', 'POST vpn']);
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
  const settings = structuredClone(fixtures.settings);
  const saves = [];
  let fileChecks = 0;
  let fileResults = [
    { group: 'core', state: 'verified' },
    { group: 'tun', state: 'verified' },
    { group: 'service', state: 'verified' },
    { group: 'dpi', state: 'optional' },
  ];
  let checkResult = 'empty';
  let debugLanguage = 'en';
  await page.route('**/*', route => {
    const { origin, pathname } = new URL(route.request().url());
    if (origin === 'http://ui.test' && pathname === '/api/components') {
      assert.equal(route.request().method(), 'GET');
      fileChecks++;
      return route.fulfill({ json: fileResults });
    }
    if (origin === 'http://ui.test' && pathname === '/api/debug-bundle' && route.request().method() === 'GET') {
      assert.equal(new URL(route.request().url()).searchParams.get('lang'), debugLanguage);
      return route.fulfill({ json: { bundle: '# Deffron Connect Safe Debug Bundle\n\n- State: disconnected\n- Service: idle\n- Recent errors: 0', copied: false } });
    }
    if (origin === 'http://ui.test' && pathname === '/api/check-config' && route.request().method() === 'POST') {
      return route.fulfill({ json: { result: checkResult, routes: 11, dns: 5 } });
    }
    if (origin === 'http://ui.test' && pathname === '/api/settings') {
      if (route.request().method() === 'POST') {
        const patch = route.request().postDataJSON();
        saves.push(structuredClone(patch));
        // Mirror the server's partial settings updates and active preset sync.
        for (const [key, value] of Object.entries(patch)) {
          if (key === 'openvpn' || key === 'dpi') Object.assign(settings[key], value);
          else if (key === 'failover') {
            const { priority, ...changes } = value;
            Object.assign(settings.failover, changes);
            Object.assign(settings.failover.priority, priority);
          } else settings[key] = value;
        }
        const { mode, targets, presets, active_preset_id } = settings.per_app;
        const active = presets.find(preset => preset.id === active_preset_id);
        if (active && mode !== 'global') Object.assign(active, { mode, targets: structuredClone(targets) });
      }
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
  await page.getByText('v1.3.3', { exact: true }).waitFor();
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
  await page.locator('.nav-item').nth(2).click();
  await page.getByRole('button', { name: 'Add app', exact: true }).click();
  const picker = page.getByRole('dialog', { name: 'Select apps' });
  const search = picker.getByRole('textbox', { name: 'Search by name or path' });
  await search.waitFor();
  assert.ok(await search.evaluate(el => el === document.activeElement));
  await page.keyboard.press('Shift+Tab');
  assert.ok(await picker.evaluate(el => el.contains(document.activeElement)));
  await page.locator('.nav-item').first().evaluate(el => el.focus());
  assert.ok(await picker.evaluate(el => el.contains(document.activeElement)));
  await page.keyboard.press('Escape');
  await picker.waitFor({ state: 'detached' });
  const add = page.getByRole('button', { name: 'Add app', exact: true });
  assert.ok(await add.evaluate(el => el === document.activeElement));
  await add.click();
  await picker.getByRole('button', { name: 'Done', exact: true }).click();
  assert.ok(await add.evaluate(el => el === document.activeElement));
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
  await dialog.getByText('Not installed', { exact: true }).waitFor();
  assert.equal(await dialog.getByText('Verified', { exact: true }).count(), 3);
  assert.equal(fileChecks, 1);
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
  assert.ok(copied.startsWith(clientName + ' v1.3.3'));
  assert.match(copied, /Deffron Connect Safe Debug Bundle/);
  assert.match(copied, /core=verified\ntun=verified\nservice=verified\ndpi=optional/);
  assert.equal(fileChecks, 1);
  fileResults = [
    { group: 'core', state: 'changed', file: 'sing-box.exe' },
    { group: 'tun', state: 'locked', file: 'wintun.dll' },
    { group: 'service', state: 'unverified', file: 'myvpn-service.exe' },
    { group: 'dpi', state: 'missing', file: 'zapret/bin/WinDivert64.sys' },
  ];
  await dialog.getByRole('button', { name: 'Recheck files' }).click();
  for (const label of ['Hash mismatch', 'Missing file', 'File in use', 'No reference hash']) {
    await dialog.getByText(label, { exact: true }).waitFor();
  }
  assert.equal(fileChecks, 2);
  assert.equal(await dialog.getByText('Configuration passed').count(), 0);
  assert.equal(await dialog.evaluate(d => d.scrollWidth > d.clientWidth || d.scrollHeight > d.clientHeight), false);
  checkResult = 'integrity';
  await check.click();
  await dialog.getByText('Check the VPN core files first.').waitFor();
  if (shots) await page.screenshot({ animations: 'disabled', path: shots + '/components-en-900x600.png' });
  await page.keyboard.press('Escape');
  await dialog.waitFor({ state: 'detached' });
  await page.getByRole('button', { name: 'Emergency network reset' }).click();
  await dialog.getByRole('button', { name: 'Cancel' }).click();
  await dialog.waitFor({ state: 'detached' });
  await page.locator('.language-switch [lang=ru]').click();
  debugLanguage = 'ru';
  await page.getByRole('button', { name: 'Диагностика', exact: true }).click();
  await dialog.getByText('Хеш не совпал', { exact: true }).waitFor();
  await dialog.getByText('Файл занят', { exact: true }).waitFor();
  assert.equal(await dialog.evaluate(d => d.scrollWidth > d.clientWidth || d.scrollHeight > d.clientHeight), false);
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
  await checkWindowClose(page, saves);
  await checkDNS(page);
  await checkSettingsDrafts(page, settings, saves);
  await checkAppRouting(page, settings, saves);
  await checkNodeClicks(page);
  // Poll local status deterministically, with every external IP request triggered by hand.
  await page.clock.install({ time: new Date('2026-01-01T00:00:00Z') });
  await page.clock.pauseAt(new Date('2026-01-01T00:00:10Z'));
  await checkProtection(page, settings, saves);
  await checkOpenVPN(page, settings, saves);
  await checkExternalIP(page, settings);
  await page.close();
  console.log(clientName, 'RU + EN, seven tabs, three window sizes');
  assert.deepEqual(issues, []);
} finally {
  await browser.close();
}
