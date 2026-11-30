// External Browser executor only. The Rust Host owns all authorization, owner /
// extension-bridge binding, URL/ref policy, request serialization and Unknown history.
import { pathToFileURL } from 'node:url';
import { createConnection } from '@playwright/mcp';
import { chromium } from 'playwright';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { CallToolRequestSchema, ListToolsRequestSchema, ListRootsRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import { readConfiguration } from './config.mjs';

// Hints are coalesced/dropped under pressure; they are not an audit authority.
let factBytesRemaining = 64 * 1024, factsBlocked = false;
function fact(event) {
  if (factsBlocked) return;
  const line = `${JSON.stringify({ schema: 1, event, headless: false })}\n`;
  const bytes = Buffer.byteLength(line);
  if (bytes > factBytesRemaining) return;
  factBytesRemaining -= bytes;
  if (!process.stderr.write(line)) {
    factsBlocked = true;
    process.stderr.once('drain', () => { factsBlocked = false; });
  }
}
const NATIVE_META = 'app.styx/browser-native';
const STATE_TOOL = 'styx_browser_state';
const BOUNDED_SNAPSHOT_TIMEOUT_MS = 15000;
const BOUNDED_SNAPSHOT_FALLBACK_DEPTH = 16;
const DOWNLOAD_SETTLE_WAIT_MS = 2000;
const stateTool = {
  name: STATE_TOOL,
  description: 'Read factual native Browser epoch/state without launching a context.',
  inputSchema: { type: 'object', properties: {}, additionalProperties: false },
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
};
let nativeEpoch = 1, nativeClosed = false, epochExhausted = false;
let closeRequestId;
let attachedBrowser;
let contextPromise, context, backend, client, server, startupPromise, closing = false, cleanupPromise;
const activeDownloads = new Set();
function extractResultText(result) {
  return (Array.isArray(result?.content) ? result.content : [])
    .filter(item => item?.type === 'text' && typeof item.text === 'string')
    .map(item => item.text)
    .join('\n');
}
function appendResultText(result, extraText) {
  const content = Array.isArray(result?.content) ? [...result.content] : [];
  content.push({ type: 'text', text: extraText });
  return { ...result, content };
}
function searchSnapshotYaml(snapshotText, toolArgs = {}) {
  let matcher = () => false;
  let queryLabel = '';
  if (typeof toolArgs.regex === 'string' && toolArgs.regex.length > 0) {
    const rawRegex = toolArgs.regex;
    queryLabel = rawRegex;
    const slashMatch = rawRegex.match(/^\/(.+)\/([gimsuy]*)$/);
    try {
      const re = slashMatch
        ? new RegExp(slashMatch[1], slashMatch[2].replace(/g/g, ''))
        : new RegExp(rawRegex);
      matcher = line => re.test(line);
    } catch {
      matcher = line => line.includes(rawRegex);
    }
  } else {
    const plain = String(toolArgs.text ?? '').trim();
    queryLabel = plain;
    const needle = plain.toLowerCase();
    matcher = needle.length > 0 ? line => line.toLowerCase().includes(needle) : () => false;
  }
  const matches = [];
  for (const line of String(snapshotText ?? '').split(/\r?\n/)) {
    if (matcher(line)) {
      matches.push(line);
      if (matches.length >= 100) break;
    }
  }
  if (matches.length === 0) {
    return `No matches found for "${queryLabel}" in bounded snapshot (depth=${BOUNDED_SNAPSHOT_FALLBACK_DEPTH}).`;
  }
  return `Found ${matches.length}${matches.length === 100 ? '+' : ''} matches in bounded snapshot (depth=${BOUNDED_SNAPSHOT_FALLBACK_DEPTH}, full snapshot exceeded ${BOUNDED_SNAPSHOT_TIMEOUT_MS}ms):\n${matches.join('\n')}`;
}
async function callToolBounded(name, args, parentSignal, timeoutMs) {
  const controller = new AbortController();
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, timeoutMs);
  const signal = parentSignal ? AbortSignal.any([parentSignal, controller.signal]) : controller.signal;
  try {
    return await client.callTool({ name, arguments: args ?? {} }, undefined, { signal });
  } catch (err) {
    if (timedOut && !parentSignal?.aborted) {
      const timeoutErr = new Error(`browser_tool_bounded_timeout:${name}`);
      timeoutErr.isBoundedTimeout = true;
      throw timeoutErr;
    }
    throw err;
  } finally {
    clearTimeout(timer);
  }
}
function advanceEpoch() {
  if (epochExhausted) return false;
  if (nativeEpoch === Number.MAX_SAFE_INTEGER) {
    epochExhausted = true;
    closing = true;
    fail();
    return false;
  }
  nativeEpoch += 1;
  return true;
}
function withNativeMeta(result, before, dispatched, reason) {
  const factual = { schema: 1, before, after: nativeEpoch, dispatched };
  if (reason) factual.reason = reason;
  return { ...result, _meta: { ...result._meta, [NATIVE_META]: factual } };
}
function refused(reason) {
  return withNativeMeta({ isError: true, content: [{ type: 'text', text: `browser_native_${reason}` }] }, nativeEpoch, false, reason);
}
function expectedEpoch(params) {
  if (!Object.hasOwn(params._meta ?? {}, NATIVE_META)) return undefined;
  const expected = params._meta[NATIVE_META];
  if (!expected || typeof expected !== 'object' || Array.isArray(expected)
      || Object.keys(expected).length !== 2 || !Object.hasOwn(expected, 'schema') || expected.schema !== 1
      || !Object.hasOwn(expected, 'expected_epoch')
      || !Number.isSafeInteger(expected.expected_epoch) || expected.expected_epoch < 1) return null;
  return expected.expected_epoch;
}
async function closeCdpAttachment() {
  const browser = attachedBrowser;
  attachedBrowser = undefined;
  context = undefined;
  if (browser) await browser.close();
}
async function cleanup() {
  if (cleanupPromise) return cleanupPromise;
  closing = true;
  cleanupPromise = (async () => {
    await startupPromise?.catch(() => {});
    await contextPromise?.catch(() => {});
    await closeCdpAttachment().catch(() => {});
    await client?.close();
    await backend?.close();
    await server?.close();
  })();
  return cleanupPromise;
}
function fail() {
  process.exitCode = 2;
  fact('browser_worker_failed');
  void cleanup().catch(() => { process.exitCode = 2; fact('browser_worker_cleanup_unconfirmed'); });
}
async function main() {
  if (process.versions.node.split('.')[0] !== '22' || process.argv.length !== 4 || process.argv[2] !== '--config') throw new Error('browser_worker_start_rejected');
  const config = readConfiguration(process.argv[3]);
  // Use the Host-owned Extension Bridge WS endpoint; no debug takeover or download.
  delete process.env.PWDEBUG;
  process.env.PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD = '1';
  const observeContext = (value, browser) => {
    const pageObserved = page => {
      advanceEpoch();
      fact('browser_native_page');
      page.on('framenavigated', frame => {
        if (frame === page.mainFrame()) {
          advanceEpoch();
          fact('browser_native_navigation');
        }
      });
      page.once('close', () => {
        advanceEpoch();
        fact('browser_native_page_closed');
      });
      page.on('download', download => {
        const record = {
          download,
          suggestedFilename: download.suggestedFilename?.() || 'download',
          url: download.url?.() || '',
          settled: false,
          failure: null,
        };
        activeDownloads.add(record);
        record.done = (async () => {
          try {
            await download.path();
            record.failure = await download.failure().catch(() => null);
          } catch (err) {
            record.failure = await download.failure().catch(() => String(err?.message || 'failed'));
          } finally {
            record.settled = true;
          }
        })();
      });
    };
    for (const page of value.pages()) pageObserved(page);
    value.on('page', pageObserved);
    let closedFactEmitted = false;
    const onClosed = () => {
      nativeClosed = true;
      advanceEpoch();
      if (!closedFactEmitted) {
        closedFactEmitted = true;
        fact('browser_native_context_closed');
      }
      if (!closing && closeRequestId === undefined) fail();
    };
    value.once('close', onClosed);
    browser?.once('disconnected', onClosed);
  };
  const getOwnedContext = () => {
    if (closing) throw new Error('browser_worker_closing');
    // Extension-Bridge mode is local Host loopback; enabling `isLocal` lets
    // `DOM.setFileInputFiles` stream local paths without 1 MiB Native Messaging JSON bloat,
    // while Host relays `Browser.setDownloadBehavior` & `chrome.downloads` completion.
    contextPromise ??= chromium.connectOverCDP(config.cdp_endpoint, {
      isLocal: true,
      timeout: 25000,
    }).then(async browser => {
      const value = browser.contexts()[0];
      if (!value) {
        await browser.close().catch(() => {});
        throw new Error('browser_cdp_unavailable');
      }
      attachedBrowser = browser;
      context = value;
      if (closing) {
        await closeCdpAttachment();
        throw new Error('browser_worker_closing');
      }
      observeContext(value, browser);
      fact('browser_native_context_open');
      return value;
    }, err => {
      if (!attachedBrowser && !closing) contextPromise = undefined;
      const wrapped = new Error('browser_cdp_unavailable');
      wrapped.cause = err;
      throw wrapped;
    });
    return contextPromise;
  };
  backend = await createConnection({
    browser: { browserName: 'chromium', isolated: false },
    capabilities: ['core'], webmcp: false, outputDir: config.output_dir,
    filePaths: 'absolute', snapshot: { mode: 'none' }, imageResponses: 'allow',
    timeouts: { idle: 0, action: 15000 },
  }, getOwnedContext);
  client = new Client({ name: 'styx-browser-native-backend', version: '0.1.0' }, { capabilities: { roots: { listChanged: false } } });
  client.setRequestHandler(ListRootsRequestSchema, async () => ({ roots: [
    { uri: pathToFileURL(config.workspace_dir).href, name: 'workspace' },
    { uri: pathToFileURL(config.output_dir).href, name: 'browser-output' },
  ] }));
  const [a, b] = InMemoryTransport.createLinkedPair();
  await backend.connect(a);
  await client.connect(b);
  server = new Server({ name: 'styx-browser-native-worker', version: '0.2.0' }, { capabilities: { tools: {} } });
  server.setRequestHandler(ListToolsRequestSchema, async () => {
    const listed = await client.listTools();
    return { ...listed, tools: [...listed.tools, stateTool] };
  });
  server.setRequestHandler(CallToolRequestSchema, async ({ params }, extra) => {
    const expected = expectedEpoch(params);
    if (expected === null) return refused('invalid');
    if (params.name === STATE_TOOL) {
      if (Object.keys(params.arguments ?? {}).length !== 0) return refused('invalid');
      // Read-only factual query: no context getter, backend RPC or policy.
      return withNativeMeta({ content: [], structuredContent: {
        schema: 1, epoch: nativeEpoch,
        ready: !!context && !nativeClosed && !closing && !epochExhausted,
        closed: nativeClosed || epochExhausted,
      } }, nativeEpoch, false);
    }
    // Reject known-invalid/stale calls before any avoidable attach.
    if (closing || nativeClosed || epochExhausted
        || (expected !== undefined && expected !== nativeEpoch)) return refused('stale');
    // Use the exact same cached promise as upstream's context getter. Record
    // before only after its initial page/lifecycle observations are installed;
    // never retry a tool/snapshot or create a replacement context on failure.
    try { await getOwnedContext(); }
    catch (error) {
      if (!attachedBrowser && error?.message === 'browser_cdp_unavailable') {
        return refused('cdp_unavailable');
      }
      throw new Error('browser_native_context_unconfirmed');
    }
    // Initialization can change the factual epoch or close the context. This
    // final guard and backend invocation have no intervening await.
    if (closing || nativeClosed || epochExhausted
        || (expected !== undefined && expected !== nativeEpoch)) return refused('stale');
    const before = nativeEpoch;
    if (params.name === 'browser_tabs'
        && ['new', 'close', 'select'].includes(params.arguments?.action)
        && !advanceEpoch()) return refused('stale');
    let result;
    if (params.name === 'browser_close'
        || (params.name === 'browser_tabs' && params.arguments?.action === 'close')) closeRequestId = extra.requestId;
    try {
      const toolArgs = params.arguments ?? {};
      const useBoundedFallback =
        (params.name === 'browser_snapshot' && toolArgs.depth === undefined)
        || params.name === 'browser_find';
      if (useBoundedFallback) {
        try {
          result = await callToolBounded(params.name, toolArgs, extra.signal, BOUNDED_SNAPSHOT_TIMEOUT_MS);
        } catch (err) {
          if (err?.isBoundedTimeout && !closing && !nativeClosed && attachedBrowser?.isConnected?.()) {
            const snapArgs = params.name === 'browser_snapshot'
              ? { ...toolArgs, depth: BOUNDED_SNAPSHOT_FALLBACK_DEPTH }
              : { depth: BOUNDED_SNAPSHOT_FALLBACK_DEPTH };
            const snapResult = await client.callTool(
              { name: 'browser_snapshot', arguments: snapArgs },
              undefined,
              { signal: extra.signal },
            );
            if (params.name === 'browser_find' && !snapResult?.isError) {
              const snapText = extractResultText(snapResult);
              const findText = searchSnapshotYaml(snapText, toolArgs);
              result = { ...snapResult, content: [{ type: 'text', text: findText }] };
            } else {
              result = snapResult?.isError
                ? snapResult
                : appendResultText(
                    snapResult,
                    `### Notice\n- Unbounded snapshot exceeded ${BOUNDED_SNAPSHOT_TIMEOUT_MS}ms and automatically fell back to depth=${BOUNDED_SNAPSHOT_FALLBACK_DEPTH}. Pass explicit \`depth\` for faster repeated inspection.`,
                  );
            }
          } else {
            throw err;
          }
        }
      } else {
        result = await client.callTool({ name: params.name, arguments: toolArgs }, undefined, { signal: extra.signal });
      }
      if (activeDownloads.size > 0) {
        const pending = Array.from(activeDownloads).filter(r => !r.settled);
        if (pending.length > 0) {
          await Promise.race([
            Promise.allSettled(pending.map(r => r.done)),
            new Promise(resolve => setTimeout(resolve, DOWNLOAD_SETTLE_WAIT_MS)),
          ]);
        }
        const notes = [];
        const existingText = extractResultText(result);
        for (const r of Array.from(activeDownloads)) {
          activeDownloads.delete(r);
          if (r.settled) {
            if (r.failure) {
              notes.push(`- Download "${r.suggestedFilename}" failed or was canceled (${r.failure}).`);
            } else if (!existingText.includes('Downloaded file') && !existingText.includes(r.suggestedFilename)) {
              notes.push(`- Verified download "${r.suggestedFilename}" completed via Chrome Downloads (output_dir: ${config.output_dir}).`);
            }
          } else {
            notes.push(`- Download "${r.suggestedFilename}" (${r.url || 'unknown URL'}) started but did not complete within ${DOWNLOAD_SETTLE_WAIT_MS}ms. Chrome may have opened a native "Save As" dialog ("Ask where to save each file before downloading"), which automation cannot dismiss; the file is NOT yet confirmed saved on disk.`);
          }
        }
        if (notes.length > 0) {
          result = appendResultText(result, `### Download Status\n${notes.join('\n')}`);
        }
      }
      if (result?.isError) {
        const errText = extractResultText(result);
        if (params.name === 'browser_click' && /Timeout\s+\d+ms\s+exceeded/i.test(errText)) {
          result = appendResultText(
            result,
            '### Styx Diagnostic\n- Click timed out. If the target element is outside the viewport, obscured, or in a scrollable pane, resize the viewport, scroll the container, or re-snapshot with bounded depth before retrying.',
          );
        }
        if (/Target page, context or browser has been closed/i.test(errText)) {
          result = appendResultText(
            result,
            `### Styx Diagnostic\n- Chrome CDP target/bridge closed (${nativeClosed ? 'extension_bridge_disconnected' : 'target_or_tab_closed'}); the desktop Chrome browser may still be alive. Retry or re-verify Styx Browser Bridge without assuming Chrome exited.`,
          );
        }
      }
      if (params.name === 'browser_close' || nativeClosed) {
        // Context detach is not Node exit/physical process-tree cleanup.
        closing = true;
        await contextPromise?.catch(() => {});
        await closeCdpAttachment();
        result = { ...result, structuredContent: { ...result.structuredContent, styx_context_closed: true } };
      }
    } catch {
      // Bytes may already have reached the native backend: never call this
      // NotSent, replay it, or disclose upstream exception/private arguments.
      return withNativeMeta(
        { isError: true, content: [{ type: 'text', text: 'browser_native_result_unconfirmed' }] },
        before,
        true,
        'result_unconfirmed',
      );
    }
    // Upstream cannot spoof this wrapper's dispatch/epoch facts.
    return withNativeMeta(result, before, true);
  });
  server.onclose = () => { void cleanup().catch(fail); };
  server.onerror = fail;
  const transport = new StdioServerTransport(process.stdin, process.stdout, { maxBufferSize: 256 * 1024 });
  const send = transport.send.bind(transport);
  transport.send = async message => {
    await send(message);
    if (closeRequestId !== undefined && message.id === closeRequestId) {
      closeRequestId = undefined;
      if (nativeClosed) void cleanup().catch(fail);
    }
  };
  await server.connect(transport);
}
process.stdin.once('end', () => { void cleanup().catch(fail); });
process.stdin.once('error', fail);
process.once('SIGTERM', () => { void cleanup().catch(fail); });
process.once('SIGINT', () => { void cleanup().catch(fail); });
startupPromise = main();
startupPromise.catch(fail);
