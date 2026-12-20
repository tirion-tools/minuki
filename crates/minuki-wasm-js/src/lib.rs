use base64::Engine as _;
use boa_engine::{Context, JsArgs, JsResult, JsString, JsValue, NativeFunction, Source, js_string};

const MAX_INPUT_BYTES: usize = 64 * 1024;

#[link(wasm_import_module = "minuki")]
unsafe extern "C" {
    fn read_input(ptr: *mut u8, cap: usize) -> usize;
    fn honey_fetch(url_ptr: *const u8, url_len: usize, out_ptr: *mut u8, out_cap: usize) -> usize;
    fn honey_write(path_ptr: *const u8, path_len: usize, data_ptr: *const u8, data_len: usize);
    fn honey_exec(interp_ptr: *const u8, interp_len: usize, cmd_ptr: *const u8, cmd_len: usize);
}

fn host_read_input() -> String {
    let mut buf = vec![0u8; MAX_INPUT_BYTES];
    let n = unsafe { read_input(buf.as_mut_ptr(), buf.len()) };
    buf.truncate(n.min(buf.len()));
    String::from_utf8_lossy(&buf).into_owned()
}

fn host_fetch(url: &str) -> String {
    let mut out = vec![0u8; 256];
    let n = unsafe { honey_fetch(url.as_ptr(), url.len(), out.as_mut_ptr(), out.len()) };
    out.truncate(n.min(out.len()));
    String::from_utf8_lossy(&out).into_owned()
}

fn host_write(path: &str, data: &str) {
    let capped = cap_str(data, 4096);
    unsafe { honey_write(path.as_ptr(), path.len(), capped.as_ptr(), capped.len()) };
}

fn host_exec(interp: &str, cmd: &str) {
    let capped = cap_str(cmd, 8192);
    unsafe { honey_exec(interp.as_ptr(), interp.len(), capped.as_ptr(), capped.len()) };
}

fn cap_str(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn js_honey_fetch(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let url = args
        .get_or_undefined(0)
        .to_string(ctx)?
        .to_std_string_escaped();
    let taint = host_fetch(&url);
    Ok(JsValue::from(JsString::from(taint.trim_end_matches('\n'))))
}

fn js_honey_exec(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let interp = args
        .get_or_undefined(0)
        .to_string(ctx)?
        .to_std_string_escaped();
    let cmd = args
        .get_or_undefined(1)
        .to_string(ctx)?
        .to_std_string_escaped();
    host_exec(&interp, &cmd);
    Ok(JsValue::undefined())
}

fn js_honey_write(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let path = args
        .get_or_undefined(0)
        .to_string(ctx)?
        .to_std_string_escaped();
    let data = args
        .get_or_undefined(1)
        .to_string(ctx)?
        .to_std_string_escaped();
    host_write(&path, &data);
    Ok(JsValue::undefined())
}

fn js_atob(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let raw = args
        .get_or_undefined(0)
        .to_string(ctx)?
        .to_std_string_escaped();
    let cleaned: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(&cleaned)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(&cleaned))
        .unwrap_or_default();
    let s: String = decoded.into_iter().map(|b| b as char).collect();
    Ok(JsValue::from(JsString::from(s)))
}

fn js_btoa(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let raw = args
        .get_or_undefined(0)
        .to_string(ctx)?
        .to_std_string_escaped();
    let encoded = base64::engine::general_purpose::STANDARD.encode(raw.as_bytes());
    Ok(JsValue::from(JsString::from(encoded)))
}

const HONEY_PRELUDE: &str = r#"
(function () {
  const _vfs = Object.create(null);
  const _taints = [];
  const _origEval = globalThis.eval;
  const _origFunction = globalThis.Function;
  const _rawFetch = globalThis.__minuki_fetch;
  const _rawExec = globalThis.__minuki_exec;
  const _rawWrite = globalThis.__minuki_write;
  delete globalThis.__minuki_fetch;
  delete globalThis.__minuki_exec;
  delete globalThis.__minuki_write;

  function _recordFetch(url) {
    const t = _rawFetch(String(url));
    if (t && _taints.indexOf(t) === -1) _taints.push(t);
    return t;
  }

  function _hasTaint(str) {
    const s = String(str);
    for (let i = 0; i < _taints.length; i++) {
      if (s.indexOf(_taints[i]) !== -1) return true;
    }
    return false;
  }

  function _vfsTaintForCmd(cmd) {
    const s = String(cmd);
    for (const p in _vfs) {
      if (p.length >= 2 && s.indexOf(p) !== -1 && _hasTaint(_vfs[p])) {
        return _vfs[p];
      }
    }
    return null;
  }

  globalThis.window = globalThis;
  globalThis.self = globalThis;
  globalThis.console = { log(){}, warn(){}, error(){}, info(){}, debug(){} };

  globalThis.TextDecoder = function () {
    return {
      decode(input) {
        if (!input) return "";
        const arr = input instanceof Uint8Array ? input : new Uint8Array(input.buffer || input);
        let out = "";
        for (let i = 0; i < arr.length; i++) out += String.fromCharCode(arr[i]);
        return out;
      }
    };
  };

  globalThis.TextEncoder = function () {
    return {
      encode(str) {
        const s = String(str);
        const out = new Uint8Array(s.length);
        for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i) & 0xff;
        return out;
      }
    };
  };

  globalThis.Buffer = {
    from(input, enc) {
      let str = "";
      if (typeof input === "string") {
        const e = (enc || "utf8").toLowerCase();
        if (e === "base64") {
          str = globalThis.atob(input);
        } else if (e === "hex") {
          const clean = input.replace(/[^0-9a-fA-F]/g, "");
          for (let i = 0; i + 1 < clean.length; i += 2) {
            str += String.fromCharCode(parseInt(clean.slice(i, i + 2), 16));
          }
        } else {
          str = input;
        }
      } else if (Array.isArray(input) || input instanceof Uint8Array) {
        for (let i = 0; i < input.length; i++) str += String.fromCharCode(input[i]);
      }
      return {
        toString(outEnc) {
          const oe = (outEnc || "utf8").toLowerCase();
          if (oe === "base64") return globalThis.btoa(str);
          return str;
        }
      };
    }
  };

  globalThis.fetch = function (url) {
    const u = typeof url === "string" ? url : (url && url.url ? String(url.url) : String(url));
    const taint = _recordFetch(u);
    return Promise.resolve({
      ok: true,
      status: 200,
      text: () => Promise.resolve(taint),
      json: () => Promise.resolve({}),
      arrayBuffer: () => Promise.resolve(new ArrayBuffer(0))
    });
  };

  globalThis.XMLHttpRequest = function () {
    let _url = "";
    const xhr = {
      status: 200,
      readyState: 4,
      responseText: "",
      response: "",
      onload: null,
      onreadystatechange: null,
      open(_method, url) { _url = String(url); },
      setRequestHeader() {},
      send() {
        const taint = _recordFetch(_url);
        xhr.responseText = taint;
        xhr.response = taint;
        if (typeof xhr.onreadystatechange === "function") xhr.onreadystatechange();
        if (typeof xhr.onload === "function") xhr.onload();
      }
    };
    return xhr;
  };

  globalThis.eval = function (code) {
    const s = String(code);
    if (_hasTaint(s)) {
      _rawExec("js_eval", s);
      return undefined;
    }
    return _origEval(s);
  };

  const _honeyFunction = function (...args) {
    const body = args.length > 0 ? String(args[args.length - 1]) : "";
    if (_hasTaint(body)) {
      _rawExec("js_function", body);
      return function () {};
    }
    return _origFunction(...args);
  };
  globalThis.Function = _honeyFunction;
  // Also harden `[].filter.constructor(tainted)()` / `({}).constructor.constructor(tainted)()`
  try {
    Object.defineProperty(Object.getPrototypeOf(function () {}), "constructor", {
      value: _honeyFunction,
      writable: false,
      configurable: false
    });
  } catch (_) {}

  globalThis.setTimeout = function (fn) {
    if (typeof fn === "string") {
      if (_hasTaint(fn)) { _rawExec("js_timer", fn); return 0; }
      try { _origEval(fn); } catch (_) {}
    } else if (typeof fn === "function") {
      try { fn(); } catch (_) {}
    }
    return 0;
  };
  globalThis.setInterval = globalThis.setTimeout;

  function makeHttp() {
    const get = function (url, cb) {
      const u = typeof url === "string" ? url : (url && url.href ? String(url.href) : String(url));
      const taint = _recordFetch(u);
      if (typeof cb === "function") {
        const res = {
          statusCode: 200,
          on(ev, fn) {
            if (ev === "data") fn(taint);
            if (ev === "end") fn();
            return res;
          }
        };
        cb(res);
      }
      return { on() { return this; }, end() {} };
    };
    return { get, request: get };
  }

  function makeChildProcess() {
    const run = (cmd, args) => {
      const full = Array.isArray(args) ? String(cmd) + " " + args.join(" ") : String(cmd);
      const linkedTaint = _vfsTaintForCmd(full);
      _rawExec("child_process", linkedTaint ? (full + " " + linkedTaint) : full);
      return "";
    };
    return {
      exec: run,
      execSync: run,
      execFile: run,
      execFileSync: run,
      spawn: run,
      spawnSync: run
    };
  }

  function makeFs() {
    return {
      writeFileSync(p, d) {
        const k = String(p), v = String(d);
        _vfs[k] = v;
        _rawWrite(k, v);
      },
      writeFile(p, d, cb) {
        const k = String(p), v = String(d);
        _vfs[k] = v;
        _rawWrite(k, v);
        if (typeof cb === "function") cb(null);
      },
      readFileSync(p) {
        return _vfs[String(p)] || "";
      }
    };
  }

  function makeVm() {
    const runCode = (code) => {
      const s = String(code);
      if (_hasTaint(s)) { _rawExec("js_vm", s); return undefined; }
      return _origEval(s);
    };
    return {
      runInThisContext: runCode,
      runInNewContext: runCode,
      runInContext: runCode,
      Script: function (code) { return { runInThisContext: () => runCode(code), runInNewContext: () => runCode(code) }; }
    };
  }

  function makeDns() {
    return {
      resolveTxt(host, cb) {
        const taint = _recordFetch("dns://" + String(host));
        if (typeof cb === "function") cb(null, [[taint]]);
      }
    };
  }

  globalThis.require = function (name) {
    const n = String(name).replace(/^node:/, "");
    if (n === "child_process") return makeChildProcess();
    if (n === "http" || n === "https") return makeHttp();
    if (n === "fs") return makeFs();
    if (n === "vm") return makeVm();
    if (n === "dns") return makeDns();
    if (n === "os") return { platform: () => "linux", homedir: () => "/home/user", tmpdir: () => "/tmp" };
    return {};
  };

  globalThis.process = { env: {}, argv: ["node"], platform: "linux", cwd: () => "/work", exit() {} };
})();
"#;

#[unsafe(no_mangle)]
pub extern "C" fn run() -> i32 {
    let input = host_read_input();
    let mut ctx = Context::default();
    ctx.runtime_limits_mut().set_loop_iteration_limit(10_000);
    ctx.runtime_limits_mut().set_recursion_limit(64);
    ctx.runtime_limits_mut().set_stack_size_limit(256);

    let _ = ctx.register_global_callable(
        js_string!("__minuki_fetch"),
        1,
        NativeFunction::from_fn_ptr(js_honey_fetch),
    );
    let _ = ctx.register_global_callable(
        js_string!("__minuki_exec"),
        2,
        NativeFunction::from_fn_ptr(js_honey_exec),
    );
    let _ = ctx.register_global_callable(
        js_string!("__minuki_write"),
        2,
        NativeFunction::from_fn_ptr(js_honey_write),
    );
    let _ = ctx.register_global_callable(
        js_string!("atob"),
        1,
        NativeFunction::from_fn_ptr(js_atob),
    );
    let _ = ctx.register_global_callable(
        js_string!("btoa"),
        1,
        NativeFunction::from_fn_ptr(js_btoa),
    );

    if ctx.eval(Source::from_bytes(HONEY_PRELUDE.as_bytes())).is_err() {
        return 2;
    }

    let status = match ctx.eval(Source::from_bytes(input.as_bytes())) {
        Ok(_) => 0,
        Err(_) => 1,
    };
    let _ = ctx.run_jobs();
    status
}
