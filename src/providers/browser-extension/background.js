const NATIVE_HOST_NAME = "com.styx.browser_bridge";
const KEEPALIVE_ALARM = "styx-bridge-keepalive";

function isAttachableUrl(rawUrl) {
  if (typeof rawUrl !== "string" || rawUrl.length === 0) {
    return false;
  }
  const lower = rawUrl.toLowerCase();
  if (
    lower.startsWith("chrome://") ||
    lower.startsWith("chrome-extension://") ||
    lower.startsWith("devtools://") ||
    lower.startsWith("edge://") ||
    lower.startsWith("chrome-search://") ||
    lower.startsWith("view-source:") ||
    lower.startsWith("about:srcdoc")
  ) {
    return false;
  }
  return (
    lower.startsWith("http://") ||
    lower.startsWith("https://") ||
    lower.startsWith("file://") ||
    lower === "about:blank"
  );
}

function parseBrowserVersion(userAgent) {
  if (typeof userAgent !== "string" || userAgent.length === 0) {
    return "Chrome/Extension-Bridge";
  }
  const edgeMatch = userAgent.match(/Edg\/([\d.]+)/);
  if (edgeMatch) {
    return `Edge/${edgeMatch[1]}`;
  }
  const chromeMatch = userAgent.match(/Chrome\/([\d.]+)/);
  if (chromeMatch) {
    return `Chrome/${chromeMatch[1]}`;
  }
  return "Chrome/Extension-Bridge";
}

function normalizeTab(tab, isolated = false) {
  return {
    id: tab.id,
    url: tab.url || tab.pendingUrl || "about:blank",
    title: tab.title || "",
    active: Boolean(tab.active),
    windowId: tab.windowId,
    groupId: typeof tab.groupId === "number" ? tab.groupId : -1,
    openerTabId: typeof tab.openerTabId === "number" ? tab.openerTabId : null,
    isolated: Boolean(isolated),
  };
}

function createExtensionController(chromeApi, env = {}) {
  const userAgent =
    typeof env.userAgent === "string"
      ? env.userAgent
      : typeof navigator !== "undefined" && navigator.userAgent
        ? navigator.userAgent
        : "Mozilla/5.0 Chrome/130.0.0.0";
  const setTimeoutFn = env.setTimeout || setTimeout;
  const clearTimeoutFn = env.clearTimeout || clearTimeout;

  let port = null;
  let hostConnected = false;
  let lastError = null;
  let reconnectTimer = null;
  let reconnectAttempt = 0;
  let creatingIsolatedCount = 0;
  const attachedTabs = new Set();
  const isolatedTabIds = new Set();
  const PROFILE_ID_KEY = "styxProfileId";
  const PROFILE_LABEL_KEY = "styxProfileLabel";
  let profileId = null;
  let profileLabel = null;
  let profileLoaded = false;
  let profileLoadPromise = null;

  function generateProfileId() {
    if (typeof globalThis.crypto?.randomUUID === "function") {
      return globalThis.crypto.randomUUID().slice(0, 8);
    }
    return Math.random().toString(36).slice(2, 10);
  }

  function normalizeProfileLabel(raw) {
    if (typeof raw !== "string") {
      return null;
    }
    const trimmed = raw.trim();
    return trimmed.length > 0 ? trimmed : null;
  }

  function storageGetLocal(keys) {
    const local = chromeApi.storage?.local;
    if (!local || typeof local.get !== "function") {
      return Promise.resolve({});
    }
    try {
      const res = local.get(keys);
      if (res && typeof res.then === "function") {
        return res.catch(() => ({}));
      }
      return new Promise((resolve) => {
        local.get(keys, (items) => {
          resolve(items && typeof items === "object" ? items : {});
        });
      });
    } catch {
      return Promise.resolve({});
    }
  }

  function storageSetLocal(items) {
    const local = chromeApi.storage?.local;
    if (!local || typeof local.set !== "function") {
      return Promise.resolve();
    }
    try {
      const res = local.set(items);
      if (res && typeof res.then === "function") {
        return res.catch(() => {});
      }
      return new Promise((resolve) => {
        local.set(items, () => resolve());
      });
    } catch {
      return Promise.resolve();
    }
  }

  async function ensureProfileLoaded() {
    if (profileLoaded) {
      return { profileId, profileLabel };
    }
    if (profileLoadPromise) {
      return profileLoadPromise;
    }
    profileLoadPromise = (async () => {
      const stored = await storageGetLocal([PROFILE_ID_KEY, PROFILE_LABEL_KEY]);
      const existingId =
        typeof stored?.[PROFILE_ID_KEY] === "string" && stored[PROFILE_ID_KEY].trim().length > 0
          ? stored[PROFILE_ID_KEY].trim()
          : null;
      profileId = existingId || generateProfileId();
      profileLabel = normalizeProfileLabel(stored?.[PROFILE_LABEL_KEY]);
      if (!existingId) {
        await storageSetLocal({ [PROFILE_ID_KEY]: profileId });
      }
      profileLoaded = true;
      profileLoadPromise = null;
      return { profileId, profileLabel };
    })();
    return profileLoadPromise;
  }

  async function setProfileLabel(rawLabel) {
    await ensureProfileLoaded();
    profileLabel = normalizeProfileLabel(rawLabel);
    await storageSetLocal({ [PROFILE_LABEL_KEY]: profileLabel });
    if (port && hostConnected) {
      await sendHello();
    }
    return { profileId, profileLabel };
  }

  void ensureProfileLoaded();

  function postToBridge(message) {
    if (!port) {
      return false;
    }
    try {
      port.postMessage(message);
      return true;
    } catch (err) {
      lastError = err?.message || String(err);
      port = null;
      hostConnected = false;
      scheduleReconnect();
      return false;
    }
  }

  function emitEvent(event, params) {
    if (!hostConnected || !port) {
      return;
    }
    postToBridge({ event, params });
  }

  async function listAttachableTabs(options = {}) {
    const excludeIsolated = Boolean(options.excludeIsolated);
    const includeFrozen = Boolean(options.includeFrozen);
    const tabs = await chromeApi.tabs.query({});
    return tabs
      .filter(
        (tab) =>
          typeof tab.id === "number" &&
          !tab.discarded &&
          (!tab.frozen || includeFrozen) &&
          isAttachableUrl(tab.url || tab.pendingUrl),
      )
      .filter((tab) => !excludeIsolated || !isolatedTabIds.has(tab.id))
      .map((tab) => normalizeTab(tab, isolatedTabIds.has(tab.id)));
  }

  async function assignTabGroup(tabId, params = {}) {
    if (typeof tabId !== "number" || typeof chromeApi.tabs?.group !== "function") {
      return -1;
    }
    const existingGroupId =
      typeof params.groupId === "number" && params.groupId >= 0 ? params.groupId : null;
    const hasTitleOrColor =
      typeof params.groupTitle === "string" || typeof params.groupColor === "string";
    if (existingGroupId === null && !hasTitleOrColor) {
      return -1;
    }
    try {
      const groupOpts =
        existingGroupId !== null
          ? { tabIds: [tabId], groupId: existingGroupId }
          : { tabIds: [tabId] };
      const groupId = await chromeApi.tabs.group(groupOpts);
      if (
        existingGroupId === null &&
        typeof groupId === "number" &&
        hasTitleOrColor &&
        typeof chromeApi.tabGroups?.update === "function"
      ) {
        const updateProps = {};
        if (typeof params.groupTitle === "string" && params.groupTitle.length > 0) {
          updateProps.title = params.groupTitle;
        }
        if (typeof params.groupColor === "string" && params.groupColor.length > 0) {
          updateProps.color = params.groupColor;
        }
        if (Object.keys(updateProps).length > 0) {
          await chromeApi.tabGroups.update(groupId, updateProps).catch(() => {});
        }
      }
      return typeof groupId === "number" ? groupId : -1;
    } catch {
      return -1;
    }
  }

  async function sendHello() {
    if (!port || !hostConnected) {
      return;
    }
    await ensureProfileLoaded();
    const tabs = await listAttachableTabs().catch(() => []);
    postToBridge({
      event: "extension.hello",
      params: {
        extensionId: chromeApi.runtime.id || "",
        profileId,
        profileLabel,
        userAgent,
        browser: parseBrowserVersion(userAgent),
        tabs,
      },
    });
  }

  async function resetFileChooserInterception(tabId) {
    if (typeof chromeApi.debugger?.sendCommand !== "function") {
      return;
    }
    try {
      await chromeApi.debugger.sendCommand(
        { tabId },
        "Page.setInterceptFileChooserDialog",
        { enabled: false },
      );
    } catch {
      // Tab may already be detached, closed, or non-attachable.
    }
  }

  async function detachTabSafe(tabId) {
    attachedTabs.delete(tabId);
    await resetFileChooserInterception(tabId);
    try {
      await chromeApi.debugger.detach({ tabId });
    } catch (err) {
      const msg = String(err?.message || err || "");
      if (!msg.toLowerCase().includes("not attached")) {
        throw err;
      }
    }
  }

  async function detachAllTabs() {
    const tabIds = Array.from(attachedTabs);
    attachedTabs.clear();
    let detached = 0;
    for (const tabId of tabIds) {
      await resetFileChooserInterception(tabId);
      try {
        await chromeApi.debugger.detach({ tabId });
        detached += 1;
      } catch {
        // Tab may already be closed or manually detached.
      }
    }
    return { detached };
  }

  async function listStyxIsolatedTabIds() {
    const tabs = await chromeApi.tabs.query({}).catch(() => []);
    const openTabIds = new Set();
    for (const tab of tabs) {
      if (typeof tab?.id === "number") {
        openTabIds.add(tab.id);
      }
    }
    for (const tracked of Array.from(isolatedTabIds)) {
      if (!openTabIds.has(tracked)) {
        isolatedTabIds.delete(tracked);
      }
    }
    const resultIds = new Set(isolatedTabIds);
    if (typeof chromeApi.tabGroups?.query === "function") {
      const groups = await chromeApi.tabGroups.query({}).catch(() => []);
      const styxGroupIds = new Set();
      for (const group of groups) {
        const title = typeof group?.title === "string" ? group.title : "";
        if (
          typeof group?.id === "number" &&
          group.id >= 0 &&
          (title === "Styx" || title.startsWith("Styx · "))
        ) {
          styxGroupIds.add(group.id);
        }
      }
      if (styxGroupIds.size > 0) {
        for (const tab of tabs) {
          if (
            typeof tab?.id === "number" &&
            typeof tab?.groupId === "number" &&
            styxGroupIds.has(tab.groupId)
          ) {
            resultIds.add(tab.id);
          }
        }
      }
    }
    return Array.from(resultIds);
  }

  async function closeStyxTabs() {
    const tabIds = await listStyxIsolatedTabIds();
    let closed = 0;
    for (const tabId of tabIds) {
      if (attachedTabs.has(tabId)) {
        await detachTabSafe(tabId).catch(() => {});
      }
      isolatedTabIds.delete(tabId);
      try {
        await chromeApi.tabs.remove(tabId);
        closed += 1;
      } catch {
        // Tab may already be closed.
      }
    }
    return { closed };
  }

  async function handleRpc(id, method, params = {}) {
    try {
      let result;
      switch (method) {
        case "tabs.list": {
          result = {
            tabs: await listAttachableTabs({
              excludeIsolated: Boolean(params.excludeIsolated),
              includeFrozen: Boolean(params.includeFrozen),
            }),
          };
          break;
        }
        case "tabs.create": {
          const isIsolated = Boolean(params.isolated);
          if (isIsolated) {
            creatingIsolatedCount += 1;
          }
          let tab;
          let groupId = -1;
          try {
            tab = await chromeApi.tabs.create({
              url:
                typeof params.url === "string" && params.url.length > 0 ? params.url : "about:blank",
              active: params.active === true,
            });
            if (isIsolated && typeof tab?.id === "number") {
              isolatedTabIds.add(tab.id);
            }
            if (typeof tab?.id === "number") {
              groupId = await assignTabGroup(tab.id, params);
            }
          } finally {
            if (isIsolated) {
              creatingIsolatedCount = Math.max(0, creatingIsolatedCount - 1);
            }
          }
          const resolvedGroupId =
            groupId >= 0 ? groupId : typeof tab?.groupId === "number" ? tab.groupId : -1;
          result = {
            tab: normalizeTab({ ...tab, groupId: resolvedGroupId }, isolatedTabIds.has(tab?.id)),
            groupId: resolvedGroupId,
          };
          break;
        }
        case "tabs.group": {
          if (params.isolated && typeof params.tabId === "number") {
            isolatedTabIds.add(params.tabId);
          }
          const groupId = await assignTabGroup(params.tabId, params);
          result = { groupId };
          break;
        }
        case "tabGroups.collapse": {
          if (
            typeof params.groupId === "number" &&
            params.groupId >= 0 &&
            typeof chromeApi.tabGroups?.update === "function"
          ) {
            await chromeApi.tabGroups
              .update(params.groupId, { collapsed: Boolean(params.collapsed) })
              .catch(() => {});
          }
          result = { ok: true };
          break;
        }
        case "tabs.remove": {
          await chromeApi.tabs.remove(params.tabId);
          attachedTabs.delete(params.tabId);
          isolatedTabIds.delete(params.tabId);
          result = { ok: true };
          break;
        }
        case "tabs.activate": {
          if (params.activate === true && typeof params.tabId === "number") {
            await chromeApi.tabs.update(params.tabId, { active: true }).catch(() => {});
          }
          result = { ok: true };
          break;
        }
        case "debugger.attach": {
          const tabId = params.tabId;
          try {
            await chromeApi.debugger.attach({ tabId }, "1.3");
          } catch (err) {
            const msg = String(err?.message || err || "").toLowerCase();
            if (msg.includes("already attached") && attachedTabs.has(tabId)) {
              await detachTabSafe(tabId).catch(() => {});
              await chromeApi.debugger.attach({ tabId }, "1.3");
            } else {
              throw err;
            }
          }
          attachedTabs.add(tabId);
          result = { ok: true };
          break;
        }
        case "debugger.detach": {
          await detachTabSafe(params.tabId);
          result = { ok: true };
          break;
        }
        case "debugger.detachAll": {
          isolatedTabIds.clear();
          result = await detachAllTabs();
          break;
        }
        case "debugger.sendCommand": {
          const target = params.sessionId
            ? { tabId: params.tabId, sessionId: params.sessionId }
            : { tabId: params.tabId };
          result = await chromeApi.debugger.sendCommand(
            target,
            params.method,
            params.params ?? {},
          );
          break;
        }
        default: {
          throw new Error(`Unknown extension RPC method: ${method}`);
        }
      }
      postToBridge({ id, result: result ?? {} });
    } catch (err) {
      postToBridge({
        id,
        error: err?.message || String(err),
      });
    }
  }

  function handlePortMessage(message) {
    if (!message || typeof message !== "object") {
      return;
    }
    if (message.type === "bridge.status") {
      const nextConnected = Boolean(message.hostConnected);
      hostConnected = nextConnected;
      if (nextConnected) {
        lastError = null;
        void sendHello();
      } else {
        isolatedTabIds.clear();
        void detachAllTabs();
      }
      return;
    }
    if (message.type === "host.hello") {
      hostConnected = true;
      lastError = null;
      void sendHello();
      return;
    }
    if (message.id !== undefined && typeof message.method === "string") {
      void handleRpc(message.id, message.method, message.params);
    }
  }

  function scheduleReconnect() {
    if (reconnectTimer !== null) {
      return;
    }
    const delays = [1000, 2000, 5000, 10000, 20000, 30000];
    const delayMs = delays[Math.min(reconnectAttempt, delays.length - 1)];
    reconnectAttempt += 1;
    reconnectTimer = setTimeoutFn(() => {
      reconnectTimer = null;
      ensureConnected();
    }, delayMs);
  }

  function ensureConnected() {
    if (port) {
      return true;
    }
    if (reconnectTimer !== null) {
      clearTimeoutFn(reconnectTimer);
      reconnectTimer = null;
    }
    try {
      const nextPort = chromeApi.runtime.connectNative(NATIVE_HOST_NAME);
      port = nextPort;
      reconnectAttempt = 0;
      nextPort.onMessage.addListener(handlePortMessage);
      nextPort.onDisconnect.addListener(() => {
        const runtimeErr = chromeApi.runtime.lastError?.message;
        if (runtimeErr) {
          lastError = runtimeErr;
        }
        if (port === nextPort) {
          port = null;
          hostConnected = false;
        }
        isolatedTabIds.clear();
        void detachAllTabs();
        scheduleReconnect();
      });
      return true;
    } catch (err) {
      lastError = err?.message || String(err);
      port = null;
      hostConnected = false;
      scheduleReconnect();
      return false;
    }
  }

  function getStatus() {
    return {
      nativeConnected: port !== null,
      hostConnected,
      attachedTabCount: attachedTabs.size,
      attachedTabIds: Array.from(attachedTabs),
      isolatedTabCount: isolatedTabIds.size,
      extensionId: chromeApi.runtime.id || "",
      profileId,
      profileLabel,
      lastError,
    };
  }

  function registerListeners() {
    chromeApi.debugger.onEvent.addListener((source, method, params) => {
      emitEvent("chrome.debugger.onEvent", [source, method, params ?? {}]);
    });

    chromeApi.debugger.onDetach.addListener((source, reason) => {
      if (typeof source?.tabId === "number") {
        attachedTabs.delete(source.tabId);
      }
      emitEvent("chrome.debugger.onDetach", [source, reason]);
    });

    chromeApi.tabs.onCreated.addListener((tab) => {
      if (
        typeof tab?.id === "number" &&
        !tab.discarded &&
        !tab.frozen &&
        isAttachableUrl(tab.url || tab.pendingUrl)
      ) {
        emitEvent("chrome.tabs.onCreated", [
          normalizeTab(tab, isolatedTabIds.has(tab.id) || creatingIsolatedCount > 0),
        ]);
      }
    });

    chromeApi.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
      const nextUrl = changeInfo?.url || tab?.url || tab?.pendingUrl;
      if (
        typeof tabId === "number" &&
        (changeInfo?.url || changeInfo?.frozen === false) &&
        !tab?.discarded &&
        !tab?.frozen &&
        isAttachableUrl(nextUrl)
      ) {
        emitEvent("chrome.tabs.onUpdated", [
          normalizeTab(
            { ...tab, id: tabId, url: nextUrl },
            isolatedTabIds.has(tabId) || creatingIsolatedCount > 0,
          ),
        ]);
      }
    });

    chromeApi.tabs.onRemoved.addListener((tabId) => {
      attachedTabs.delete(tabId);
      isolatedTabIds.delete(tabId);
      emitEvent("chrome.tabs.onRemoved", [tabId]);
    });

    chromeApi.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
      if (msg?.type === "styx.popup.getStatus") {
        ensureConnected();
        void ensureProfileLoaded()
          .then(() => listStyxIsolatedTabIds())
          .then((ids) => sendResponse({ ...getStatus(), isolatedTabCount: ids.length }))
          .catch(() => sendResponse(getStatus()));
        return true;
      }
      if (msg?.type === "styx.popup.setProfileLabel") {
        void setProfileLabel(msg?.profileLabel)
          .then(() => listStyxIsolatedTabIds().catch(() => []))
          .then((ids) => sendResponse({ ...getStatus(), isolatedTabCount: ids.length }))
          .catch(() => sendResponse(getStatus()));
        return true;
      }
      if (msg?.type === "styx.popup.detachAll") {
        void detachAllTabs().then(async () => {
          const ids = await listStyxIsolatedTabIds().catch(() => []);
          sendResponse({ ...getStatus(), isolatedTabCount: ids.length });
        });
        return true;
      }
      if (msg?.type === "styx.popup.closeStyxTabs") {
        void closeStyxTabs().then(() =>
          sendResponse({ ...getStatus(), isolatedTabCount: 0 }),
        );
        return true;
      }
      if (msg?.type === "styx.popup.reconnect") {
        if (port) {
          try {
            port.disconnect();
          } catch {}
          port = null;
          hostConnected = false;
        }
        ensureConnected();
        sendResponse(getStatus());
        return false;
      }
      return false;
    });

    if (chromeApi.alarms?.create && chromeApi.alarms?.onAlarm) {
      chromeApi.alarms.create(KEEPALIVE_ALARM, { periodInMinutes: 1 });
      chromeApi.alarms.onAlarm.addListener((alarm) => {
        if (alarm?.name === KEEPALIVE_ALARM) {
          ensureConnected();
        }
      });
    }

    chromeApi.runtime.onInstalled?.addListener?.(() => {
      ensureConnected();
    });
    chromeApi.runtime.onStartup?.addListener?.(() => {
      ensureConnected();
    });
    chromeApi.tabs.onActivated?.addListener?.(() => {
      ensureConnected();
    });

    if (chromeApi.downloads?.onCreated?.addListener) {
      chromeApi.downloads.onCreated.addListener((item) => {
        if (!hostConnected || attachedTabs.size === 0 || typeof item?.id !== "number") {
          return;
        }
        emitEvent("chrome.downloads.onCreated", [
          {
            id: item.id,
            url: item.finalUrl || item.url || "",
            filename: item.filename || "",
            mime: item.mime || "",
            state: item.state || "in_progress",
            totalBytes: typeof item.totalBytes === "number" ? item.totalBytes : -1,
            bytesReceived: typeof item.bytesReceived === "number" ? item.bytesReceived : 0,
          },
        ]);
      });
    }

    if (chromeApi.downloads?.onDeterminingFilename?.addListener) {
      chromeApi.downloads.onDeterminingFilename.addListener((item, suggest) => {
        if (typeof suggest === "function") {
          try {
            suggest();
          } catch {}
        }
        if (!hostConnected || attachedTabs.size === 0 || typeof item?.id !== "number") {
          return;
        }
        emitEvent("chrome.downloads.onDeterminingFilename", [
          {
            id: item.id,
            url: item.finalUrl || item.url || "",
            filename: item.filename || "",
            mime: item.mime || "",
            state: item.state || "in_progress",
            totalBytes: typeof item.totalBytes === "number" ? item.totalBytes : -1,
            bytesReceived: typeof item.bytesReceived === "number" ? item.bytesReceived : 0,
          },
        ]);
      });
    }

    if (chromeApi.downloads?.onChanged?.addListener) {
      chromeApi.downloads.onChanged.addListener((delta) => {
        if (!hostConnected || attachedTabs.size === 0 || typeof delta?.id !== "number") {
          return;
        }
        const state = delta.state?.current;
        if (state !== "complete" && state !== "interrupted") {
          return;
        }
        const emitChanged = (item) => {
          emitEvent("chrome.downloads.onChanged", [
            {
              id: delta.id,
              state,
              error: delta.error?.current || item?.error || "",
              filename: item?.filename || delta.filename?.current || "",
              url: item?.finalUrl || item?.url || "",
              totalBytes: typeof item?.totalBytes === "number" ? item.totalBytes : -1,
              bytesReceived: typeof item?.bytesReceived === "number" ? item.bytesReceived : 0,
            },
          ]);
        };
        if (typeof chromeApi.downloads?.search === "function") {
          void chromeApi.downloads
            .search({ id: delta.id })
            .then((items) => emitChanged(Array.isArray(items) ? items[0] : null))
            .catch(() => emitChanged(null));
        } else {
          emitChanged(null);
        }
      });
    }
  }

  return {
    ensureConnected,
    handlePortMessage,
    detachAllTabs,
    closeStyxTabs,
    getStatus,
    registerListeners,
  };
}

if (typeof globalThis !== "undefined") {
  globalThis.__styxExtensionTools = {
    NATIVE_HOST_NAME,
    isAttachableUrl,
    parseBrowserVersion,
    createExtensionController,
  };
  if (globalThis.chrome?.runtime?.connectNative && globalThis.chrome?.debugger) {
    const controller = createExtensionController(globalThis.chrome);
    controller.registerListeners();
    controller.ensureConnected();
  }
}
