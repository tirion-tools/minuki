// Minuki Browser Shield — MV3 Background Service Worker
// 100% offline: runs pure-Rust `minuki_wasm_browser.wasm` (`maillookalike` + `minuki-intel`).
// Zero cloud lookups, zero URL telemetry, zero persistent logging of card data.

import {
  assessCardReader,
  assessCheckout,
  assessNavigation,
  assessWebRtc,
  inspectCheckoutScript,
  inspectClipboard,
  inspectFakeCaptcha,
} from "./wasm-bridge.js";

const ext = globalThis.browser ?? globalThis.chrome;

// Volatile per-tab status map (cleared on tab close / navigation).
const tabStatus = new Map();

async function getPausedHosts() {
  try {
    const res = await ext.storage.local.get({ pausedHosts: [] });
    return new Set(Array.isArray(res.pausedHosts) ? res.pausedHosts : []);
  } catch {
    return new Set();
  }
}

async function isHostPaused(urlStr) {
  try {
    const host = new URL(urlStr).hostname.toLowerCase();
    const paused = await getPausedHosts();
    return paused.has(host);
  } catch {
    return false;
  }
}

function recordTabAlert(tabId, severity, alert) {
  if (typeof tabId !== "number" || tabId < 0) return;
  const cur = tabStatus.get(tabId) ?? { state: "protected", alerts: [] };
  if (severity === "danger" || cur.state !== "danger") {
    cur.state = severity;
  }
  if (alert && cur.alerts.length < 10) {
    cur.alerts.push(alert);
  }
  tabStatus.set(tabId, cur);

  try {
    if (ext.action?.setBadgeText) {
      ext.action.setBadgeText({ tabId, text: severity === "danger" ? "!" : "i" });
      ext.action.setBadgeBackgroundColor({
        tabId,
        color: severity === "danger" ? "#c62828" : "#d97706",
      });
    }
  } catch {
    // Badge APIs are optional on some mobile browsers.
  }
}

// Check top-level page navigations for Chromium-156 IDN spoofs, brand lookalikes, and blocklist hits.
ext.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  if (changeInfo.status === "loading" && changeInfo.url) {
    tabStatus.set(tabId, { state: "protected", alerts: [] });
    try {
      ext.action?.setBadgeText?.({ tabId, text: "" });
    } catch {
      // ignore
    }
  }

  const targetUrl = changeInfo.url || (changeInfo.status === "complete" ? tab?.url : null);
  if (!targetUrl || !/^https?:\/\//i.test(targetUrl)) return;
  if (await isHostPaused(targetUrl)) return;

  try {
    const nav = await assessNavigation(targetUrl);
    if (nav && nav.verdict !== "safe" && nav.alert) {
      const sev = nav.verdict === "danger" ? "danger" : "caution";
      recordTabAlert(tabId, sev, nav.alert);
      ext.tabs.sendMessage(tabId, {
        type: "minuki_show_banner",
        severity: sev,
        alert: nav.alert,
      }).catch(() => {});
    }
  } catch {
    // Fail open on unexpected Wasm error — never break normal browsing.
  }
});

ext.tabs.onRemoved.addListener((tabId) => {
  tabStatus.delete(tabId);
});

ext.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  (async () => {
    const tabId = sender?.tab?.id;
    const senderUrl = sender?.tab?.url || msg?.pageUrl || "";

    if (msg?.type === "minuki_get_popup_state") {
      const activeTabs = await ext.tabs.query({ active: true, currentWindow: true });
      const active = activeTabs[0];
      const host = (() => {
        try {
          return new URL(active?.url || "").hostname.toLowerCase();
        } catch {
          return "";
        }
      })();
      const pausedHosts = await getPausedHosts();
      const status = (active?.id != null && tabStatus.get(active.id)) || {
        state: "protected",
        alerts: [],
      };
      sendResponse({
        host,
        paused: host ? pausedHosts.has(host) : false,
        state: status.state,
        alerts: status.alerts,
      });
      return;
    }

    if (msg?.type === "minuki_toggle_pause") {
      const host = String(msg.host || "").toLowerCase();
      if (!host) {
        sendResponse({ ok: false });
        return;
      }
      const paused = await getPausedHosts();
      if (paused.has(host)) {
        paused.delete(host);
      } else {
        paused.add(host);
      }
      await ext.storage.local.set({ pausedHosts: Array.from(paused) });
      sendResponse({ ok: true, paused: paused.has(host) });
      return;
    }

    if (senderUrl && (await isHostPaused(senderUrl))) {
      sendResponse({ paused: true });
      return;
    }

    switch (msg?.type) {
      case "minuki_inspect_clipboard": {
        const res = await inspectClipboard(msg.text);
        if (res?.verdict === "block" && res.alert) {
          recordTabAlert(tabId, "danger", res.alert);
        }
        sendResponse(res);
        return;
      }
      case "minuki_inspect_fake_captcha": {
        const flagged = await inspectFakeCaptcha(msg.text);
        if (flagged) {
          const alert = {
            title: "Stop — This looks like a fake \"Verify you are human\" scam",
            summary:
              "Real security checks never ask you to press Win+R, open PowerShell or Terminal, or paste a command.",
            action: "Close this tab. Do not follow the copy-and-paste instructions on this page.",
            technical_detail: "detector=fake_captcha_dom",
          };
          recordTabAlert(tabId, "danger", alert);
          sendResponse({ flagged: true, alert });
        } else {
          sendResponse({ flagged: false });
        }
        return;
      }
      case "minuki_assess_checkout": {
        const res = await assessCheckout({
          page_url: msg.pageUrl || senderUrl,
          destination_url: msg.destinationUrl,
          payload: msg.payload || "",
          card_digits: Array.isArray(msg.cardDigits) ? msg.cardDigits : [],
          recent_card_read: Boolean(msg.recentCardRead),
          crypto_used_after_card_read: Boolean(msg.cryptoUsedAfterCardRead),
        });
        if (res?.should_block && res?.assessment?.alert) {
          recordTabAlert(tabId, "danger", res.assessment.alert);
        }
        sendResponse(res);
        return;
      }
      case "minuki_assess_webrtc": {
        const res = await assessWebRtc({
          page_url: msg.pageUrl || senderUrl,
          ice_urls: Array.isArray(msg.iceUrls) ? msg.iceUrls : [],
          ice_usernames: Array.isArray(msg.iceUsernames) ? msg.iceUsernames : [],
          data_channel_payload_len: Number(msg.dataChannelPayloadLen || 0),
        });
        if (res?.should_block && res?.alert) {
          recordTabAlert(tabId, "danger", res.alert);
        }
        sendResponse(res);
        return;
      }
      case "minuki_assess_card_reader": {
        const res = await assessCardReader({
          page_url: msg.pageUrl || senderUrl,
          script_url: String(msg.scriptUrl || ""),
        });
        if (res?.suspicious && res?.alert) {
          recordTabAlert(tabId, "danger", res.alert);
        }
        sendResponse(res);
        return;
      }
      case "minuki_inspect_checkout_script": {
        const res = await inspectCheckoutScript(msg.body || "");
        if (res?.suspicious) {
          const alert = {
            title: "Caution — Unusual hidden script on this checkout page",
            summary:
              "Minuki noticed an obfuscated script reading payment inputs on this page. Your card has not been sent anywhere unexpected yet.",
            action:
              "Stay alert and consider using PayPal or Apple Pay instead of typing a card directly.",
            technical_detail: `script_rules=${(res.reasons || []).join(",")}`,
          };
          recordTabAlert(tabId, "caution", alert);
          sendResponse({ suspicious: true, alert });
        } else {
          sendResponse({ suspicious: false });
        }
        return;
      }
      case "minuki_local_skimmer_block": {
        if (msg.alert) {
          recordTabAlert(tabId, "danger", msg.alert);
        }
        sendResponse({ ok: true });
        return;
      }
      default:
        sendResponse({ ignored: true });
    }
  })().catch(() => {
    sendResponse({ error: true });
  });

  return true; // Keep message channel open for async response.
});
