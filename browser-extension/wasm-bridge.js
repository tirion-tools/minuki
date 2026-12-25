// Zero-dependency WebAssembly loader for `minuki_wasm_browser.wasm`.
// Compatible with Chrome, Edge, Brave, Firefox, and Safari (macOS + iOS) MV3.

const ext = globalThis.browser ?? globalThis.chrome;
const encoder = new TextEncoder();
const decoder = new TextDecoder();

let wasmPromise = null;

async function getInstance() {
  if (!wasmPromise) {
    wasmPromise = (async () => {
      const url = ext.runtime.getURL("wasm/minuki_wasm_browser.wasm");
      const resp = await fetch(url);
      const bytes = await resp.arrayBuffer();
      const { instance } = await WebAssembly.instantiate(bytes, {});
      return instance.exports;
    })();
  }
  return wasmPromise;
}

function writeUtf8(exports, text) {
  const bytes = encoder.encode(text);
  const ptr = exports.minuki_alloc(bytes.length);
  new Uint8Array(exports.memory.buffer, ptr, bytes.length).set(bytes);
  return { ptr, len: bytes.length };
}

function readResultJson(exports, outLen) {
  const ptr = exports.minuki_result_ptr();
  const len = outLen ?? exports.minuki_result_len();
  const slice = new Uint8Array(exports.memory.buffer, ptr, len);
  const copy = new Uint8Array(len);
  copy.set(slice);
  return JSON.parse(decoder.decode(copy));
}

async function callJson(fnName, inputStr) {
  const exports = await getInstance();
  const { ptr, len } = writeUtf8(exports, inputStr);
  try {
    const outLen = exports[fnName](ptr, len);
    return readResultJson(exports, outLen);
  } finally {
    exports.minuki_dealloc(ptr, len);
  }
}

async function callBool(fnName, inputStr) {
  const exports = await getInstance();
  const { ptr, len } = writeUtf8(exports, inputStr);
  try {
    return exports[fnName](ptr, len) === 1;
  } finally {
    exports.minuki_dealloc(ptr, len);
  }
}

export async function inspectClipboard(text) {
  return callJson("minuki_inspect_clipboard", String(text ?? ""));
}

export async function inspectFakeCaptcha(visibleText) {
  return callBool("minuki_inspect_fake_captcha", String(visibleText ?? ""));
}

export async function inspectCheckoutScript(scriptBody) {
  return callJson("minuki_inspect_checkout_script", String(scriptBody ?? ""));
}

export async function assessCheckout(payloadObj) {
  return callJson("minuki_assess_checkout", JSON.stringify(payloadObj));
}

export async function assessWebRtc(payloadObj) {
  return callJson("minuki_assess_webrtc", JSON.stringify(payloadObj));
}

export async function assessCardReader(payloadObj) {
  return callJson("minuki_assess_card_reader", JSON.stringify(payloadObj));
}

export async function assessNavigation(url) {
  return callJson("minuki_assess_navigation", JSON.stringify({ url: String(url ?? "") }));
}

export async function loadSignedBlocklist(blobBytes, sigBytes, pubkeyBytes, minCreatedUnix = 0) {
  const exports = await getInstance();
  const bPtr = exports.minuki_alloc(blobBytes.length);
  const sPtr = exports.minuki_alloc(sigBytes.length);
  const pPtr = exports.minuki_alloc(pubkeyBytes.length);
  try {
    new Uint8Array(exports.memory.buffer, bPtr, blobBytes.length).set(blobBytes);
    new Uint8Array(exports.memory.buffer, sPtr, sigBytes.length).set(sigBytes);
    new Uint8Array(exports.memory.buffer, pPtr, pubkeyBytes.length).set(pubkeyBytes);
    const rc = exports.minuki_load_blocklist(
      bPtr,
      blobBytes.length,
      sPtr,
      sigBytes.length,
      pPtr,
      pubkeyBytes.length,
      BigInt(minCreatedUnix)
    );
    return rc === 0;
  } finally {
    exports.minuki_dealloc(bPtr, blobBytes.length);
    exports.minuki_dealloc(sPtr, sigBytes.length);
    exports.minuki_dealloc(pPtr, pubkeyBytes.length);
  }
}
