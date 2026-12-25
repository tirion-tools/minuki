// Minuki Browser Shield — ISOLATED World Bridge, Fake-CAPTCHA Observer & Shadow-DOM Banner
// Runs at `document_start` BEFORE `content-main.js` so it catches the one-time nonce handshake.

(() => {
  const ext = globalThis.browser ?? globalThis.chrome;
  let channelNonce = null;
  let reqEventName = null;
  let resEventName = null;
  let sensitivePage = false;
  let fakeCaptchaWarned = false;
  let iframeSwapWarned = false;
  let activeBannerHost = null;
  const displayedAlertKeys = new Set();
  const displayedAlerts = [];

  function replyToMain(id, payload) {
    if (!resEventName || !id) return;
    window.dispatchEvent(
      new CustomEvent(resEventName, { detail: { id, payload } })
    );
  }

  // Receive one-time per-page random nonce from `content-main.js` at document_start.
  function onHandshake(ev) {
    const nonce = ev?.detail?.nonce;
    if (channelNonce || typeof nonce !== "string" || nonce.length < 16) return;
    channelNonce = nonce;
    reqEventName = `minuki:req:${nonce}`;
    resEventName = `minuki:res:${nonce}`;
    window.removeEventListener("minuki:handshake", onHandshake, true);
    window.addEventListener(reqEventName, onMainRequest, true);
  }
  window.addEventListener("minuki:handshake", onHandshake, true);
  // Signal MAIN world in case MAIN executed before ISOLATED on Firefox/Safari.
  window.dispatchEvent(new CustomEvent("minuki:bridge-ready"));

  async function onMainRequest(ev) {
    const detail = ev?.detail;
    if (!detail || typeof detail.action !== "string") return;
    const { id, action, payload } = detail;

    try {
      if (action === "inspect_clipboard") {
        const res = await ext.runtime.sendMessage({
          type: "minuki_inspect_clipboard",
          text: payload?.text || "",
          pageUrl: location.href,
        });
        if (res?.verdict === "block" && res.alert) {
          showBanner("danger", res.alert);
        }
        replyToMain(id, res);
        return;
      }

      if (action === "assess_checkout" || action === "assess_checkout_notify") {
        const res = await ext.runtime.sendMessage({
          type: "minuki_assess_checkout",
          pageUrl: payload?.pageUrl || location.href,
          destinationUrl: payload?.destinationUrl || "",
          payload: payload?.payload || "",
          cardDigits: payload?.cardDigits || [],
          recentCardRead: Boolean(payload?.recentCardRead),
          cryptoUsedAfterCardRead: Boolean(payload?.cryptoUsedAfterCardRead),
        });
        if (res?.should_block && res?.assessment?.alert) {
          showBanner("danger", res.assessment.alert);
        }
        replyToMain(id, res);
        return;
      }

      if (action === "webrtc_blocked_sync") {
        const res = await ext.runtime.sendMessage({
          type: "minuki_assess_webrtc",
          pageUrl: payload?.pageUrl || location.href,
          iceUrls: payload?.iceUrls || [],
          iceUsernames: payload?.iceUsernames || [],
          dataChannelPayloadLen: payload?.dataChannelPayloadLen || 0,
        });
        showBanner(
          "danger",
          res?.alert || {
            title: "Blocked a hidden WebRTC credit card skimmer on this page",
            summary:
              "A script on this checkout tried to open a hidden WebRTC channel while payment card fields were active.",
            action: "Do not complete checkout here. Close this tab or use PayPal/Apple Pay.",
            technical_detail: "webrtc_blocked=true",
          }
        );
        return;
      }

      if (action === "card_reader_detected") {
        const res = await ext.runtime.sendMessage({
          type: "minuki_assess_card_reader",
          pageUrl: payload?.pageUrl || location.href,
          scriptUrl: payload?.scriptUrl || "",
        });
        if (res?.suspicious && res?.alert) {
          showBanner("danger", res.alert);
        }
        return;
      }

      if (action === "skimmer_blocked_sync") {
        const alert = payload?.fallbackAlert || {
          title: "Blocked a possible credit card skimmer on this page",
          summary: "An unrecognized script tried to send your payment card details to another website.",
          action: "Do not complete checkout here. Consider paying with PayPal or Apple Pay.",
          technical_detail: "",
        };
        showBanner("danger", alert);
        // Confirm & record via background Wasm engine.
        ext.runtime
          .sendMessage({
            type: "minuki_assess_checkout",
            pageUrl: payload?.pageUrl || location.href,
            destinationUrl: payload?.destinationUrl || "",
            payload: payload?.payload || "",
            cardDigits: payload?.cardDigits || [],
          })
          .then((res) => {
            if (!res?.should_block) {
              ext.runtime.sendMessage({
                type: "minuki_local_skimmer_block",
                alert,
              });
            }
          })
          .catch(() => {});
        return;
      }

      if (action === "sensitive_form_active") {
        sensitivePage = true;
        return;
      }
    } catch {
      replyToMain(id, null);
    }
  }

  // Receive top-level navigation warnings (IDN spoof / lookalike / blocklist) from background.js.
  ext.runtime.onMessage.addListener((msg) => {
    if (msg?.type === "minuki_show_banner" && msg.alert) {
      showBanner(msg.severity === "danger" ? "danger" : "caution", msg.alert);
    }
  });

  // =========================================================================
  // Un-spoofable Closed Shadow-DOM Plain-English Warning Banner
  // =========================================================================
  function showBanner(severity, alert) {
    // Only render banner in the top-level document (or fallback to current frame if top is cross-origin).
    if (window.top !== window) return;

    // Accumulate multiple distinct skimmer alerts on the same checkout (e.g. dual-skimmer infections!)
    const key = `${alert?.title || ""}|${alert?.technical_detail || ""}`;
    if (!displayedAlertKeys.has(key)) {
      displayedAlertKeys.add(key);
      displayedAlerts.push({ severity, alert });
    }
    const effectiveDanger = displayedAlerts.some((x) => x.severity === "danger");
    const primary = displayedAlerts[0]?.alert || alert;
    const extraCount = displayedAlerts.length - 1;

    if (activeBannerHost) {
      try {
        activeBannerHost.remove();
      } catch {
        // ignore
      }
      activeBannerHost = null;
    }

    const host = document.createElement("div");
    host.style.cssText =
      "position:fixed!important;top:0!important;left:0!important;right:0!important;z-index:2147483647!important;margin:0!important;padding:0!important;all:initial;";
    const shadow = host.attachShadow({ mode: "closed" });

    const isDanger = effectiveDanger;
    const bg = isDanger ? "#991b1b" : "#92400e";
    const border = isDanger ? "#fca5a5" : "#fcd34d";
    const badgeText =
      extraCount > 0
        ? `MINUKI SHIELD · ${displayedAlerts.length} SEPARATE THREATS BLOCKED`
        : isDanger
        ? "MINUKI SHIELD · BLOCKED"
        : "MINUKI SHIELD · CAUTION";

    const style = document.createElement("style");
    style.textContent = `
      .wrap {
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
        background: ${bg};
        color: #ffffff;
        border-bottom: 3px solid ${border};
        box-shadow: 0 6px 24px rgba(0, 0, 0, 0.35);
        padding: 14px 20px;
        line-height: 1.45;
        font-size: 14px;
      }
      .inner {
        max-width: 960px;
        margin: 0 auto;
        display: flex;
        flex-direction: column;
        gap: 6px;
      }
      .top {
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 12px;
      }
      .badge {
        font-size: 11px;
        font-weight: 700;
        letter-spacing: 0.06em;
        background: rgba(255, 255, 255, 0.16);
        padding: 2px 8px;
        border-radius: 4px;
      }
      .title {
        font-size: 16px;
        font-weight: 700;
        margin: 2px 0 0 0;
      }
      .body {
        margin: 0;
        color: #f9fafb;
      }
      .action {
        margin: 2px 0 0 0;
        font-weight: 600;
        color: #fef3c7;
      }
      .row {
        display: flex;
        align-items: center;
        gap: 12px;
        margin-top: 6px;
        flex-wrap: wrap;
      }
      button {
        cursor: pointer;
        border-radius: 6px;
        font-size: 13px;
        font-weight: 600;
        padding: 6px 12px;
        border: 1px solid rgba(255, 255, 255, 0.35);
        background: rgba(255, 255, 255, 0.14);
        color: #ffffff;
      }
      button.primary {
        background: #ffffff;
        color: #111827;
        border-color: #ffffff;
      }
      details {
        font-size: 12px;
        color: #e5e7eb;
        margin-top: 4px;
      }
      code {
        background: rgba(0, 0, 0, 0.25);
        padding: 2px 5px;
        border-radius: 4px;
        word-break: break-all;
      }
    `;

    const wrap = document.createElement("div");
    wrap.className = "wrap";
    wrap.setAttribute("role", "alert");

    const inner = document.createElement("div");
    inner.className = "inner";

    const top = document.createElement("div");
    top.className = "top";
    const badge = document.createElement("span");
    badge.className = "badge";
    badge.textContent = badgeText;
    top.appendChild(badge);

    const dismiss = document.createElement("button");
    dismiss.textContent = "Dismiss";
    dismiss.addEventListener("click", () => {
      host.remove();
      if (activeBannerHost === host) activeBannerHost = null;
    });
    top.appendChild(dismiss);

    const title = document.createElement("div");
    title.className = "title";
    title.textContent = primary.title || "Minuki Security Alert";

    const summary = document.createElement("p");
    summary.className = "body";
    summary.textContent =
      extraCount > 0
        ? `${primary.summary || ""} (+ ${extraCount} additional suspicious script(s) detected on this same checkout.)`
        : primary.summary || "";

    const actionEl = document.createElement("p");
    actionEl.className = "action";
    actionEl.textContent = primary.action || "";

    inner.appendChild(top);
    inner.appendChild(title);
    inner.appendChild(summary);
    if (primary.action) inner.appendChild(actionEl);

    const allTech = displayedAlerts
      .map((x) => x.alert?.technical_detail)
      .filter(Boolean)
      .join(" | ");
    if (allTech) {
      const details = document.createElement("details");
      const sum = document.createElement("summary");
      sum.textContent = "Show technical details";
      const code = document.createElement("code");
      code.textContent = allTech;
      details.appendChild(sum);
      details.appendChild(code);
      inner.appendChild(details);
    }

    wrap.appendChild(inner);
    shadow.appendChild(style);
    shadow.appendChild(wrap);

    const mount = () => {
      const root = document.documentElement || document.body;
      if (root) {
        root.appendChild(host);
        activeBannerHost = host;
      }
    };
    if (document.documentElement) {
      mount();
    } else {
      document.addEventListener("DOMContentLoaded", mount, { once: true });
    }
  }

  // =========================================================================
  // Visual Fake-CAPTCHA Overlay Observer + Dynamic Checkout Script Observer
  // =========================================================================
  let scanTimer = null;
  function scheduleDomScan() {
    if (scanTimer) return;
    scanTimer = setTimeout(async () => {
      scanTimer = null;
      if (!document.body) return;

      // 1. Check whether checkout card fields exist on this page (and detect Payhijack/CompatSkim
      //    fake payment form overlay swapping a hidden legitimate Stripe/Adyen/Braintree iframe).
      const ccField = document.querySelector(
        'input[autocomplete*="cc-number"], input[autocomplete*="cc-csc"], input[name*="cardnumber" i], input[id*="cardnumber" i]'
      );
      if (ccField) {
        sensitivePage = true;
        if (!iframeSwapWarned && window.top === window) {
          const LEGIT_PAYMENT_IFRAME_HOSTS = new Set([
            "js.stripe.com",
            "checkoutshopper-live.adyen.com",
            "assets.braintreegateway.com",
          ]);
          const iframes = document.querySelectorAll("iframe[src]");
          for (const frame of iframes) {
            const rawSrc = String(frame.getAttribute("src") || "");
            let parsed = null;
            try {
              parsed = new URL(rawSrc, location.href);
            } catch {
              continue;
            }
            const host = parsed.hostname.toLowerCase();
            const isLegitPayFrame =
              (parsed.protocol === "https:" || parsed.protocol === "http:") &&
              (LEGIT_PAYMENT_IFRAME_HOSTS.has(host) ||
                ((host === "paypal.com" || host.endsWith(".paypal.com")) &&
                  parsed.pathname.toLowerCase().startsWith("/smart/buttons")));
            if (isLegitPayFrame) {
              const cs = getComputedStyle(frame);
              const hidden =
                cs.display === "none" ||
                cs.visibility === "hidden" ||
                Number(cs.opacity) === 0 ||
                (frame.offsetWidth === 0 && frame.offsetHeight === 0);
              if (hidden) {
                iframeSwapWarned = true;
                showBanner("danger", {
                  title: "Warning — Hidden payment form swap detected on this checkout",
                  summary:
                    "This page hid its real payment provider frame and placed a separate credit card form on top — a classic credit card skimmer trick.",
                  action: "Do not enter your card number here. Close this tab or call the store.",
                  technical_detail: `hidden_payment_iframe=${parsed.origin}${parsed.pathname}`.slice(
                    0,
                    120
                  ),
                });
                break;
              }
            }
          }
        }
      }

      // 2. Fake-CAPTCHA overlay check (catches ClickFix BEFORE user clicks Copy).
      if (!fakeCaptchaWarned && window.top === window) {
        const text = (document.body.innerText || "").slice(0, 12000);
        if (
          text.length >= 40 &&
          /(win\s*\+\s*r|windows\s*\+\s*r|ctrl\s*\+\s*v|powershell|terminal|file explorer)/i.test(
            text
          )
        ) {
          try {
            const res = await ext.runtime.sendMessage({
              type: "minuki_inspect_fake_captcha",
              text,
              pageUrl: location.href,
            });
            if (res?.flagged && res.alert) {
              fakeCaptchaWarned = true;
              showBanner("danger", res.alert);
            }
          } catch {
            // ignore
          }
        }
      }
    }, 350);
  }

  const startObserver = () => {
    const target = document.documentElement || document;
    const obs = new MutationObserver((mutations) => {
      scheduleDomScan();
      if (!sensitivePage) return;
      for (const m of mutations) {
        for (const node of m.addedNodes) {
          if (node.nodeType === 1 && node.tagName === "SCRIPT") {
            const inlineBody = node.textContent || "";
            if (inlineBody.length >= 64) {
              ext.runtime
                .sendMessage({
                  type: "minuki_inspect_checkout_script",
                  body: inlineBody.slice(0, 65536),
                  pageUrl: location.href,
                })
                .then((res) => {
                  if (res?.suspicious && res.alert) {
                    showBanner("caution", res.alert);
                  }
                })
                .catch(() => {});
            }
          }
        }
      }
    });
    obs.observe(target, { childList: true, subtree: true });
    scheduleDomScan();
  };

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", startObserver, { once: true });
  } else {
    startObserver();
  }
})();
