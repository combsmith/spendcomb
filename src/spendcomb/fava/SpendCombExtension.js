// Fava extension JS module for SpendComb (executes across SPA sidebar navigation).
function showStatus(root, msg) {
  const statusEl = root.querySelector("#spendcomb-status");
  if (statusEl) {
    statusEl.textContent = msg;
  }
}

function endpointBaseUrl() {
  const path = window.location.pathname;
  return path.endsWith("/") ? path : path + "/";
}

async function postJson(root, endpoint, body) {
  const csrf = root.dataset.csrf || "";
  const resp = await fetch(endpointBaseUrl() + endpoint, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-SpendComb-CSRF": csrf,
    },
    body: JSON.stringify(body),
  });
  const data = await resp.json();
  if (!resp.ok || !data.ok) {
    throw new Error(data.error || "HTTP " + resp.status);
  }
  return data;
}

function bindVerdictButtons(root) {
  root.querySelectorAll("button[data-verdict]").forEach(function (btn) {
    btn.addEventListener("click", async function () {
      try {
        const payload = {
          tx_id: btn.dataset.txId,
          verdict: btn.dataset.verdict,
          fingerprint: btn.dataset.fingerprint || "",
          merchant_key: btn.dataset.merchantKey || null,
        };
        const result = await postJson(root, "verdict", payload);
        let note = "";
        if (result.beancount_status === "skipped") {
          note = " (ledger annotation skipped; saved in state only)";
        } else if (result.beancount_status === "disabled") {
          note = " (write_beancount disabled; saved in state only)";
        }
        const msg = "Recorded " + payload.verdict + " for " + payload.tx_id + note + ".";
        showStatus(root, msg);
        try {
          window.sessionStorage.setItem("spendcomb_status", msg);
        } catch (_err) {
          // Ignore storage restrictions
        }
        window.location.reload();
      } catch (err) {
        showStatus(root, "Error: " + err.message);
      }
    });
  });
}

function bindRefundControls(root) {
  root.querySelectorAll("button[data-refund-clear]").forEach(function (btn) {
    btn.addEventListener("click", async function () {
      try {
        const slug = btn.dataset.refundClear;
        await postJson(root, "refund", { action: "clear", slug: slug });
        showStatus(root, "Cleared refund expectation for " + slug + ".");
        window.location.reload();
      } catch (err) {
        showStatus(root, "Error: " + err.message);
      }
    });
  });

  const form = root.querySelector("#spendcomb-refund-form");
  if (!form) {
    return;
  }
  form.addEventListener("submit", async function (ev) {
    ev.preventDefault();
    const formData = new FormData(form);
    try {
      const payload = {
        action: "set",
        slug: String(formData.get("slug") || "").trim(),
        account: String(formData.get("account") || "").trim(),
        currency: String(formData.get("currency") || "").trim(),
        expected_amount: String(formData.get("expected_amount") || "").trim(),
        due_by: String(formData.get("due_by") || "").trim(),
        cadence: String(formData.get("cadence") || "monthly").trim(),
      };
      await postJson(root, "refund", payload);
      showStatus(root, "Saved expected refund for " + payload.slug + ".");
      window.location.reload();
    } catch (err) {
      showStatus(root, "Error: " + err.message);
    }
  });
}

function bindSpendCombPage() {
  const root = document.querySelector(".spendcomb-ext");
  if (!root || root.dataset.spendcombBound === "1") {
    return;
  }
  root.dataset.spendcombBound = "1";
  try {
    const saved = window.sessionStorage.getItem("spendcomb_status");
    if (saved) {
      showStatus(root, saved);
      window.sessionStorage.removeItem("spendcomb_status");
    }
  } catch (_err) {
    // Ignore storage restrictions
  }
  bindVerdictButtons(root);
  bindRefundControls(root);
}

export default {
  init() {},
  onExtensionPageLoad() {
    bindSpendCombPage();
  },
};
