const ext = globalThis.browser ?? globalThis.chrome;

async function refresh() {
  const res = await ext.runtime.sendMessage({ type: "minuki_get_popup_state" });
  const dot = document.getElementById("dot");
  const title = document.getElementById("statusTitle");
  const hostLabel = document.getElementById("hostLabel");
  const pauseBtn = document.getElementById("pauseBtn");
  const alertBox = document.getElementById("alertBox");
  const alertTitle = document.getElementById("alertTitle");
  const alertSummary = document.getElementById("alertSummary");

  const host = res?.host || "";
  hostLabel.textContent = host || "Browser page";

  dot.className = "dot";
  if (res?.paused) {
    dot.classList.add("paused");
    title.textContent = "Paused on this site";
  } else if (res?.state === "danger") {
    dot.classList.add("danger");
    title.textContent = "Threat blocked on this page";
  } else if (res?.state === "caution") {
    dot.classList.add("caution");
    title.textContent = "Caution on this page";
  } else {
    title.textContent = "Protection is on";
  }

  if (Array.isArray(res?.alerts) && res.alerts.length > 0) {
    const latest = res.alerts[res.alerts.length - 1];
    alertBox.style.display = "block";
    alertTitle.textContent = latest.title || "";
    alertSummary.textContent = latest.summary || "";
  } else {
    alertBox.style.display = "none";
  }

  if (host) {
    pauseBtn.disabled = false;
    pauseBtn.textContent = res?.paused ? "Resume protection on this site" : "Pause on this site";
    pauseBtn.onclick = async () => {
      await ext.runtime.sendMessage({ type: "minuki_toggle_pause", host });
      await refresh();
    };
  } else {
    pauseBtn.disabled = true;
    pauseBtn.textContent = "Not applicable on this page";
  }
}

refresh().catch(() => {});
