import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const dir = path.dirname(fileURLToPath(import.meta.url));
const EXPECTED_EXTENSION_ID = 'cncjpfhbbnibdjkcheeimdfklfiknibl';

function computeExtensionIdFromKey(keyB64) {
  const der = Buffer.from(keyB64, 'base64');
  const hash = crypto.createHash('sha256').update(der).digest().subarray(0, 16);
  let id = '';
  for (const byte of hash) {
    id += String.fromCharCode(97 + (byte >> 4));
    id += String.fromCharCode(97 + (byte & 0x0f));
  }
  return id;
}

function createFakeChrome(tabsList) {
  const listeners = {
    debuggerEvent: [],
    debuggerDetach: [],
    tabCreated: [],
    tabUpdated: [],
    tabRemoved: [],
    runtimeMessage: [],
    alarm: [],
    portMessage: [],
    portDisconnect: [],
  };
  const posted = [];
  const attached = new Set();
  const sentCommands = [];
  const windowUpdates = [];
  const tabUpdates = [];
  const groupUpdates = [];
  const groups = new Map();
  let nextTabId = 99;
  let nextGroupId = 500;
  let failOnDisconnect = null;

  const port = {
    postMessage(msg) {
      posted.push(msg);
    },
    disconnect() {
      for (const cb of listeners.portDisconnect) cb();
    },
    onMessage: { addListener: cb => listeners.portMessage.push(cb) },
    onDisconnect: { addListener: cb => listeners.portDisconnect.push(cb) },
  };

  const storageData = {};
  const chrome = {
    storage: {
      local: {
        async get(keys) {
          if (Array.isArray(keys)) {
            const out = {};
            for (const k of keys) {
              if (k in storageData) out[k] = storageData[k];
            }
            return out;
          }
          if (typeof keys === "string") {
            return keys in storageData ? { [keys]: storageData[keys] } : {};
          }
          return { ...storageData };
        },
        async set(items) {
          Object.assign(storageData, items || {});
        },
      },
    },
    runtime: {
      id: EXPECTED_EXTENSION_ID,
      lastError: null,
      connectNative(name) {
        assert.equal(name, 'com.styx.browser_bridge');
        return port;
      },
      onMessage: { addListener: cb => listeners.runtimeMessage.push(cb) },
      onInstalled: { addListener() {} },
      onStartup: { addListener() {} },
    },
    tabs: {
      async query() {
        return tabsList;
      },
      async create(opts) {
        const created = {
          id: nextTabId++,
          url: opts.url,
          title: 'New',
          active: opts.active === true,
          windowId: 1,
          groupId: -1,
        };
        tabsList.push(created);
        return created;
      },
      async remove(tabId) {
        const idx = tabsList.findIndex(t => t.id === tabId);
        if (idx >= 0) tabsList.splice(idx, 1);
      },
      async update(tabId, props) {
        tabUpdates.push({ tabId, props });
        const tab = tabsList.find(t => t.id === tabId);
        if (tab) Object.assign(tab, props);
        return tab;
      },
      async group(opts) {
        const groupId = typeof opts.groupId === 'number' ? opts.groupId : nextGroupId++;
        if (!groups.has(groupId)) {
          groups.set(groupId, { id: groupId, title: '', color: 'grey', collapsed: false });
        }
        for (const tabId of opts.tabIds || []) {
          const tab = tabsList.find(t => t.id === tabId);
          if (tab) tab.groupId = groupId;
        }
        return groupId;
      },
      onCreated: { addListener: cb => listeners.tabCreated.push(cb) },
      onUpdated: { addListener: cb => listeners.tabUpdated.push(cb) },
      onRemoved: { addListener: cb => listeners.tabRemoved.push(cb) },
      onActivated: { addListener() {} },
    },
    tabGroups: {
      async query() {
        return Array.from(groups.values());
      },
      async update(groupId, props) {
        groupUpdates.push({ groupId, props });
        const prev = groups.get(groupId) || { id: groupId, title: '', color: 'grey', collapsed: false };
        const updated = { ...prev, ...props };
        groups.set(groupId, updated);
        return updated;
      },
    },
    windows: {
      async update(windowId, props) {
        windowUpdates.push({ windowId, props });
        return {};
      },
    },
    debugger: {
      async attach(target, version) {
        assert.equal(version, '1.3');
        attached.add(target.tabId);
      },
      async detach(target) {
        if (!attached.has(target.tabId)) {
          throw new Error('Debugger is not attached to the tab with id: ' + target.tabId);
        }
        attached.delete(target.tabId);
      },
      async sendCommand(target, method, params) {
        sentCommands.push({ target, method, params });
        return { ok: true, method };
      },
      onEvent: { addListener: cb => listeners.debuggerEvent.push(cb) },
      onDetach: { addListener: cb => listeners.debuggerDetach.push(cb) },
    },
    downloads: {
      onCreated: { addListener: cb => (listeners.downloadCreated ??= []).push(cb) },
      onDeterminingFilename: { addListener: cb => (listeners.downloadDetermining ??= []).push(cb) },
      onChanged: { addListener: cb => (listeners.downloadChanged ??= []).push(cb) },
      async search(query) {
        return listeners._downloadItems?.filter(item => item.id === query?.id) ?? [];
      },
    },
    alarms: {
      create() {},
      onAlarm: { addListener: cb => listeners.alarm.push(cb) },
    },
  };

  return {
    chrome,
    storageData,
    posted,
    attached,
    sentCommands,
    windowUpdates,
    tabUpdates,
    groupUpdates,
    listeners,
    groups,
    emitPort(msg) {
      for (const cb of listeners.portMessage) cb(msg);
    },
    emitDisconnect(errMsg) {
      chrome.runtime.lastError = errMsg ? { message: errMsg } : null;
      for (const cb of listeners.portDisconnect) cb();
      chrome.runtime.lastError = null;
    },
    setFailOnDisconnect(val) { failOnDisconnect = val; },
  };
}

test('manifest has deterministic extension ID, minimal permissions, and icons exist', () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(dir, 'manifest.json'), 'utf8'));
  assert.equal(manifest.manifest_version, 3);
  assert.equal(computeExtensionIdFromKey(manifest.key), EXPECTED_EXTENSION_ID);
  assert.deepEqual(manifest.permissions, ['debugger', 'tabs', 'tabGroups', 'downloads', 'nativeMessaging', 'alarms', 'storage']);
  for (const rel of ['icons/icon16.png', 'icons/icon48.png', 'icons/icon128.png', 'popup.html', 'popup.js', 'background.js']) {
    assert.ok(fs.existsSync(path.join(dir, rel)), `missing ${rel}`);
  }
});

test('background controller connects, filters chrome:// tabs, forwards RPCs/events, and cleans up on host disconnect', async () => {
  const code = fs.readFileSync(path.join(dir, 'background.js'), 'utf8');
  const fake = createFakeChrome([
    { id: 1, url: 'chrome://extensions/', title: 'Extensions', active: false, windowId: 1 },
    { id: 2, url: 'https://dash.cloudflare.com/', title: 'Cloudflare', active: true, windowId: 1 },
    { id: 3, url: 'chrome-extension://other/index.html', title: 'Other', active: false, windowId: 1 },
  ]);
  const sandbox = {
    globalThis: null,
    chrome: undefined,
    navigator: { userAgent: 'Mozilla/5.0 Chrome/158.0.0.0 Safari/537.36' },
    setTimeout,
    clearTimeout,
  };
  sandbox.globalThis = sandbox;
  vm.runInNewContext(code, sandbox);

  const tools = sandbox.__styxExtensionTools;
  assert.equal(tools.isAttachableUrl('chrome://settings'), false);
  assert.equal(tools.isAttachableUrl('https://example.com'), true);
  assert.equal(tools.parseBrowserVersion('Mozilla/5.0 Chrome/158.0.8127.88 Safari/537.36'), 'Chrome/158.0.8127.88');

  const controller = tools.createExtensionController(fake.chrome, {
    userAgent: sandbox.navigator.userAgent,
    setTimeout: () => 1,
    clearTimeout() {},
  });
  controller.registerListeners();
  assert.equal(controller.ensureConnected(), true);

  // Bridge reports Host connected -> controller emits extension.hello with only attachable tabs.
  fake.emitPort({ type: 'bridge.status', hostConnected: true });
  await new Promise(r => setImmediate(r));
  const hello = fake.posted.find(m => m.event === 'extension.hello');
  assert.ok(hello);
  assert.equal(hello.params.browser, 'Chrome/158.0.0.0');
  assert.deepEqual(hello.params.tabs.map(t => t.id), [2]);

  // Attach tab 2 and send a CDP command (including child sessionId forwarding).
  fake.emitPort({ id: 10, method: 'debugger.attach', params: { tabId: 2 } });
  await new Promise(r => setImmediate(r));
  assert.ok(fake.attached.has(2));
  assert.deepEqual(JSON.parse(JSON.stringify(fake.posted.at(-1))), { id: 10, result: { ok: true } });

  fake.emitPort({
    id: 11,
    method: 'debugger.sendCommand',
    params: { tabId: 2, sessionId: 'child-1', method: 'Page.bringToFront', params: {} },
  });
  await new Promise(r => setImmediate(r));
  assert.deepEqual(JSON.parse(JSON.stringify(fake.sentCommands.at(-1))), {
    target: { tabId: 2, sessionId: 'child-1' },
    method: 'Page.bringToFront',
    params: {},
  });
  assert.equal(fake.tabUpdates.length, 0);
  assert.equal(fake.windowUpdates.length, 0);

  // Background Tab Group creation defaults to active:false, assigns group title/color, and excludes isolated tabs from excludeIsolated queries.
  fake.emitPort({
    id: 12,
    method: 'tabs.create',
    params: {
      url: 'https://example.org/bg',
      isolated: true,
      groupTitle: 'Styx · 1',
      groupColor: 'blue',
    },
  });
  await new Promise(r => setImmediate(r));
  const createReply = JSON.parse(JSON.stringify(fake.posted.at(-1)));
  assert.equal(createReply.id, 12);
  assert.equal(createReply.result.tab.active, false);
  assert.equal(createReply.result.tab.isolated, true);
  assert.equal(createReply.result.groupId, 500);
  assert.deepEqual(JSON.parse(JSON.stringify(fake.groupUpdates.at(-1))), {
    groupId: 500,
    props: { title: 'Styx · 1', color: 'blue' },
  });

  fake.emitPort({ id: 13, method: 'tabs.list', params: { excludeIsolated: true } });
  await new Promise(r => setImmediate(r));
  const listFiltered = JSON.parse(JSON.stringify(fake.posted.at(-1)));
  assert.deepEqual(listFiltered.result.tabs.map(t => t.id), [2]);

  fake.emitPort({ id: 14, method: 'tabs.activate', params: { tabId: 2 } });
  await new Promise(r => setImmediate(r));
  assert.equal(fake.windowUpdates.length, 0);
  assert.equal(fake.tabUpdates.length, 0);

  // Extension events forward to bridge while Host is connected.
  for (const cb of fake.listeners.debuggerEvent) cb({ tabId: 2 }, 'Page.loadEventFired', { timestamp: 1 });
  assert.equal(fake.posted.at(-1).event, 'chrome.debugger.onEvent');

  // Host disconnect detaches attached tabs cleanly.
  fake.emitPort({ type: 'bridge.status', hostConnected: false });
  await new Promise(r => setImmediate(r));
  assert.equal(fake.attached.size, 0);
  assert.equal(controller.getStatus().hostConnected, false);
});

test('tabs.list excludes discarded Memory Saver tabs and debugger.attach self-heals only self-owned tabs', async () => {
  const code = fs.readFileSync(path.join(dir, 'background.js'), 'utf8');
  const fake = createFakeChrome([
    { id: 10, url: 'https://example.com/active', title: 'Active', active: true, windowId: 1, discarded: false },
    { id: 11, url: 'https://example.com/sleeping', title: 'Sleeping', active: false, windowId: 1, discarded: true },
  ]);
  const externalAttached = new Set([12]);
  const origAttach = fake.chrome.debugger.attach;
  fake.chrome.debugger.attach = async (target, version) => {
    if (fake.attached.has(target.tabId) || externalAttached.has(target.tabId)) {
      throw new Error('Another debugger is already attached to the tab with id: ' + target.tabId);
    }
    return origAttach(target, version);
  };

  const sandbox = {
    globalThis: null,
    chrome: undefined,
    navigator: { userAgent: 'Mozilla/5.0 Chrome/158.0.0.0 Safari/537.36' },
    setTimeout,
    clearTimeout,
  };
  sandbox.globalThis = sandbox;
  vm.runInNewContext(code, sandbox);

  const controller = sandbox.__styxExtensionTools.createExtensionController(fake.chrome, {
    userAgent: sandbox.navigator.userAgent,
    setTimeout: () => 1,
    clearTimeout() {},
  });
  controller.registerListeners();
  controller.ensureConnected();
  fake.emitPort({ type: 'bridge.status', hostConnected: true });
  await new Promise(r => setImmediate(r));

  fake.emitPort({ id: 20, method: 'tabs.list', params: { excludeIsolated: true } });
  await new Promise(r => setImmediate(r));
  const listReply = JSON.parse(JSON.stringify(fake.posted.at(-1)));
  assert.deepEqual(listReply.result.tabs.map(t => t.id), [10]);

  // Attach tab 10 normally, then re-attach tab 10 (self-owned) -> detaches and re-attaches cleanly.
  fake.emitPort({ id: 21, method: 'debugger.attach', params: { tabId: 10 } });
  await new Promise(r => setImmediate(r));
  assert.equal(fake.posted.at(-1).id, 21);
  assert.deepEqual(JSON.parse(JSON.stringify(fake.posted.at(-1).result)), { ok: true });

  fake.emitPort({ id: 22, method: 'debugger.attach', params: { tabId: 10 } });
  await new Promise(r => setImmediate(r));
  assert.equal(fake.posted.at(-1).id, 22);
  assert.deepEqual(JSON.parse(JSON.stringify(fake.posted.at(-1).result)), { ok: true });

  // Unowned externally attached tab 12 MUST NOT be detached/stolen.
  fake.emitPort({ id: 23, method: 'debugger.attach', params: { tabId: 12 } });
  await new Promise(r => setImmediate(r));
  assert.equal(fake.posted.at(-1).id, 23);
  assert.match(fake.posted.at(-1).error, /already attached/);
  assert.equal(externalAttached.has(12), true);
});

test('tabGroups.collapse and popup getStatus/closeStyxTabs manage Styx Tab Groups without touching personal tabs', async () => {
  const code = fs.readFileSync(path.join(dir, 'background.js'), 'utf8');
  const tabsList = [
    { id: 1, url: 'https://personal.example/', title: 'Personal', active: true, windowId: 1, groupId: -1 },
    { id: 50, url: 'https://stale-styx.example/', title: 'Stale Styx', active: false, windowId: 1, groupId: 900 },
  ];
  const fake = createFakeChrome(tabsList);
  fake.groups.set(900, { id: 900, title: 'Styx · 9', color: 'cyan', collapsed: false });

  const sandbox = {
    globalThis: null,
    chrome: undefined,
    navigator: { userAgent: 'Mozilla/5.0 Chrome/158.0.0.0 Safari/537.36' },
    setTimeout,
    clearTimeout,
  };
  sandbox.globalThis = sandbox;
  vm.runInNewContext(code, sandbox);

  const controller = sandbox.__styxExtensionTools.createExtensionController(fake.chrome, {
    userAgent: sandbox.navigator.userAgent,
    setTimeout: () => 1,
    clearTimeout() {},
  });
  controller.registerListeners();
  controller.ensureConnected();
  fake.emitPort({ type: 'bridge.status', hostConnected: true });
  await new Promise(r => setImmediate(r));

  // Create a fresh isolated tab in a new group and attach it.
  fake.emitPort({
    id: 30,
    method: 'tabs.create',
    params: { url: 'https://styx-new.example/', isolated: true, groupTitle: 'Styx · 10', groupColor: 'blue' },
  });
  await new Promise(r => setImmediate(r));
  const newTabId = fake.posted.at(-1).result.tab.id;
  const newGroupId = fake.posted.at(-1).result.groupId;

  fake.emitPort({ id: 31, method: 'debugger.attach', params: { tabId: newTabId } });
  await new Promise(r => setImmediate(r));
  assert.ok(fake.attached.has(newTabId));

  // tabGroups.collapse toggles Chrome Tab Group collapse state.
  fake.emitPort({ id: 32, method: 'tabGroups.collapse', params: { groupId: newGroupId, collapsed: true } });
  await new Promise(r => setImmediate(r));
  assert.equal(fake.groups.get(newGroupId).collapsed, true);

  fake.emitPort({ id: 33, method: 'tabGroups.collapse', params: { groupId: newGroupId, collapsed: false } });
  await new Promise(r => setImmediate(r));
  assert.equal(fake.groups.get(newGroupId).collapsed, false);

  async function sendRuntimeMessage(msg) {
    return new Promise((resolve) => {
      let handledAsync = false;
      for (const cb of fake.listeners.runtimeMessage) {
        if (cb(msg, {}, resolve) === true) handledAsync = true;
      }
      assert.equal(handledAsync, true);
    });
  }

  // getStatus discovers both the freshly tracked tab and the pre-existing "Styx · 9" tab (2 total), excluding personal tab 1.
  const statusBefore = await sendRuntimeMessage({ type: 'styx.popup.getStatus' });
  assert.equal(statusBefore.isolatedTabCount, 2);

  // closeStyxTabs detaches and removes both Styx tabs, leaving only personal tab 1.
  const statusAfter = await sendRuntimeMessage({ type: 'styx.popup.closeStyxTabs' });
  assert.equal(statusAfter.isolatedTabCount, 0);
  assert.equal(fake.attached.has(newTabId), false);
  assert.deepEqual(tabsList.map(t => t.id), [1]);
});

test('frozen tabs are filtered from hello and SharedExisting list but allowed with includeFrozen and announced on unfreeze', async () => {
  const code = fs.readFileSync(path.join(dir, 'background.js'), 'utf8');
  const tabsList = [
    { id: 1, url: 'https://active.example/', title: 'Active', active: true, windowId: 1, groupId: -1, frozen: false, discarded: false },
    { id: 2, url: 'https://frozen-personal.example/', title: 'Frozen Personal', active: false, windowId: 1, groupId: -1, frozen: true, discarded: false },
    { id: 3, url: 'https://frozen-styx.example/', title: 'Frozen Styx', active: false, windowId: 1, groupId: 77, frozen: true, discarded: false },
  ];
  const fake = createFakeChrome(tabsList);

  const sandbox = {
    globalThis: null,
    chrome: undefined,
    navigator: { userAgent: 'Mozilla/5.0 Chrome/158.0.0.0 Safari/537.36' },
    setTimeout,
    clearTimeout,
  };
  sandbox.globalThis = sandbox;
  vm.runInNewContext(code, sandbox);

  const controller = sandbox.__styxExtensionTools.createExtensionController(fake.chrome, {
    userAgent: sandbox.navigator.userAgent,
    setTimeout: () => 1,
    clearTimeout() {},
  });
  controller.registerListeners();
  controller.ensureConnected();
  fake.emitPort({ type: 'bridge.status', hostConnected: true });
  await new Promise(r => setImmediate(r));

  const hello = fake.posted.find(m => m.event === 'extension.hello');
  assert.ok(hello);
  assert.deepEqual(hello.params.tabs.map(t => t.id), [1]);

  fake.emitPort({ id: 100, method: 'tabs.list', params: { excludeIsolated: true } });
  await new Promise(r => setImmediate(r));
  assert.deepEqual(JSON.parse(JSON.stringify(fake.posted.at(-1))).result.tabs.map(t => t.id), [1]);

  fake.emitPort({ id: 101, method: 'tabs.list', params: { excludeIsolated: false, includeFrozen: true } });
  await new Promise(r => setImmediate(r));
  assert.deepEqual(JSON.parse(JSON.stringify(fake.posted.at(-1))).result.tabs.map(t => t.id), [1, 2, 3]);

  // Frozen created tab or updated frozen tab must not be announced prematurely.
  for (const cb of fake.listeners.tabCreated) {
    cb({ id: 4, url: 'https://new-frozen.example/', title: 'New Frozen', active: false, windowId: 1, groupId: -1, frozen: true, discarded: false });
  }
  for (const cb of fake.listeners.tabUpdated) {
    cb(2, { title: 'Frozen Personal' }, tabsList[1]);
  }
  assert.equal(fake.posted.some(m => m.event === 'chrome.tabs.onCreated'), false);
  assert.equal(fake.posted.some(m => m.event === 'chrome.tabs.onUpdated'), false);

  // When Chrome unfreezes tab 2 (`changeInfo.frozen === false`), it is announced.
  tabsList[1].frozen = false;
  for (const cb of fake.listeners.tabUpdated) {
    cb(2, { frozen: false }, tabsList[1]);
  }
  const unfrozenEvent = fake.posted.find(m => m.event === 'chrome.tabs.onUpdated');
  assert.ok(unfrozenEvent);
  assert.equal(unfrozenEvent.params[0].id, 2);
  assert.equal(unfrozenEvent.params[0].url, 'https://frozen-personal.example/');
});

test('detach and disconnect reset Page.setInterceptFileChooserDialog and downloads forward only while attached', async () => {
  const code = fs.readFileSync(path.join(dir, 'background.js'), 'utf8');
  const fake = createFakeChrome([
    { id: 7, url: 'https://example.com/upload', title: 'Upload', active: true, windowId: 1 },
  ]);
  const sandbox = {
    globalThis: null,
    chrome: undefined,
    navigator: { userAgent: 'Mozilla/5.0 Chrome/158.0.0.0 Safari/537.36' },
    setTimeout,
    clearTimeout,
  };
  sandbox.globalThis = sandbox;
  vm.runInNewContext(code, sandbox);

  const controller = sandbox.__styxExtensionTools.createExtensionController(fake.chrome, {
    userAgent: sandbox.navigator.userAgent,
    setTimeout: () => 1,
    clearTimeout() {},
  });
  controller.registerListeners();
  controller.ensureConnected();
  fake.emitPort({ type: 'bridge.status', hostConnected: true });
  await new Promise(r => setImmediate(r));

  // Unattached download is ignored so normal personal browsing never leaks to Host.
  for (const cb of fake.listeners.downloadCreated) {
    cb({ id: 90, url: 'https://personal.example/file.zip', filename: '/tmp/file.zip', state: 'in_progress' });
  }
  assert.equal(fake.posted.some(m => m.event === 'chrome.downloads.onCreated'), false);

  // Attach tab 7, then receive download events -> forwarded with search lookup.
  fake.emitPort({ id: 1, method: 'debugger.attach', params: { tabId: 7 } });
  await new Promise(r => setImmediate(r));
  fake.listeners._downloadItems = [{
    id: 91,
    finalUrl: 'http://127.0.0.1/dl.txt',
    filename: '/tmp/downloads/dl.txt',
    totalBytes: 12,
    bytesReceived: 12,
    state: 'complete',
  }];
  let suggestCalled = false;
  for (const cb of fake.listeners.downloadDetermining) {
    cb({ id: 91, finalUrl: 'http://127.0.0.1/dl.txt', filename: 'dl.txt', totalBytes: 12, bytesReceived: 0, state: 'in_progress' }, () => {
      suggestCalled = true;
    });
  }
  assert.equal(suggestCalled, true);
  assert.equal(fake.posted.some(m => m.event === 'chrome.downloads.onDeterminingFilename'), true);
  for (const cb of fake.listeners.downloadChanged) {
    cb({ id: 91, state: { current: 'complete' } });
  }
  await new Promise(r => setImmediate(r));
  const changed = fake.posted.find(m => m.event === 'chrome.downloads.onChanged');
  assert.ok(changed);
  assert.equal(changed.params[0].filename, '/tmp/downloads/dl.txt');

  // Disconnect resets file chooser interception before debugger.detach.
  fake.emitDisconnect('bridge exited');
  await new Promise(r => setImmediate(r));
  const resetCmd = fake.sentCommands.find(
    cmd => cmd.target?.tabId === 7 && cmd.method === 'Page.setInterceptFileChooserDialog',
  );
  assert.ok(resetCmd, 'expected Page.setInterceptFileChooserDialog reset on disconnect');
  assert.deepEqual(JSON.parse(JSON.stringify(resetCmd.params)), { enabled: false });
  assert.equal(fake.attached.has(7), false);
});

test('profileId persists in storage and is reported in extension.hello and getStatus', async () => {
  const code = fs.readFileSync(path.join(dir, 'background.js'), 'utf8');
  const fake = createFakeChrome([]);
  fake.storageData.styxProfileId = 'prof-work';
  fake.storageData.styxProfileLabel = 'Work Profile';

  const sandbox = {
    console,
    setTimeout,
    clearTimeout,
    setInterval,
    clearInterval,
    navigator: { userAgent: 'Mozilla/5.0 Chrome/158.0.0.0 Safari/537.36' },
  };
  sandbox.globalThis = sandbox;
  vm.runInNewContext(code, sandbox);

  const controller = sandbox.__styxExtensionTools.createExtensionController(fake.chrome, {
    userAgent: sandbox.navigator.userAgent,
    setTimeout: () => 1,
    clearTimeout() {},
  });
  controller.registerListeners();
  controller.ensureConnected();
  fake.emitPort({ type: 'bridge.status', hostConnected: true });
  await new Promise(r => setImmediate(r));
  await new Promise(r => setImmediate(r));

  const hello = fake.posted.find(m => m.event === 'extension.hello');
  assert.ok(hello, 'expected extension.hello');
  assert.equal(hello.params.profileId, 'prof-work');
  assert.equal(hello.params.profileLabel, 'Work Profile');

  const status = controller.getStatus();
  assert.equal(status.profileId, 'prof-work');
  assert.equal(status.profileLabel, 'Work Profile');
});

test('styx.popup.setProfileLabel persists label and re-sends extension.hello when connected', async () => {
  const code = fs.readFileSync(path.join(dir, 'background.js'), 'utf8');
  const fake = createFakeChrome([]);

  const sandbox = {
    console,
    setTimeout,
    clearTimeout,
    setInterval,
    clearInterval,
    navigator: { userAgent: 'Mozilla/5.0 Chrome/158.0.0.0 Safari/537.36' },
  };
  sandbox.globalThis = sandbox;
  vm.runInNewContext(code, sandbox);

  const controller = sandbox.__styxExtensionTools.createExtensionController(fake.chrome, {
    userAgent: sandbox.navigator.userAgent,
    setTimeout: () => 1,
    clearTimeout() {},
  });
  controller.registerListeners();
  controller.ensureConnected();
  fake.emitPort({ type: 'bridge.status', hostConnected: true });
  await new Promise(r => setImmediate(r));
  await new Promise(r => setImmediate(r));

  const initialHellos = fake.posted.filter(m => m.event === 'extension.hello').length;
  assert.ok(initialHellos >= 1);

  const msgListener = fake.listeners.runtimeMessage[0];
  assert.equal(typeof msgListener, 'function');

  const updatedStatus = await new Promise(resolve => {
    msgListener(
      { type: 'styx.popup.setProfileLabel', profileLabel: '  Research Profile  ' },
      {},
      resolve,
    );
  });

  assert.equal(updatedStatus.profileLabel, 'Research Profile');
  assert.ok(typeof updatedStatus.profileId === 'string' && updatedStatus.profileId.length > 0);
  assert.equal(fake.storageData.styxProfileLabel, 'Research Profile');
  assert.equal(fake.storageData.styxProfileId, updatedStatus.profileId);

  const hellosAfterUpdate = fake.posted.filter(m => m.event === 'extension.hello');
  assert.ok(hellosAfterUpdate.length > initialHellos, 'expected re-sent extension.hello');
  const latestHello = hellosAfterUpdate[hellosAfterUpdate.length - 1];
  assert.equal(latestHello.params.profileId, updatedStatus.profileId);
  assert.equal(latestHello.params.profileLabel, 'Research Profile');
});
