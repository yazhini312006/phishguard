const form = document.getElementById("scan-form");
const urlInput = document.getElementById("url-input");
const scanBtn = document.getElementById("scan-btn");
const errorBanner = document.getElementById("error-banner");
const resultSection = document.getElementById("result-section");

const verdictPill = document.getElementById("verdict-pill");
const resultUrl = document.getElementById("result-url");
const phishScore = document.getElementById("phish-score");
const riskBar = document.getElementById("risk-bar");
const confidenceVal = document.getElementById("confidence-val");
const modelName = document.getElementById("model-name");
const signalsList = document.getElementById("signals-list");
const featuresBody = document.getElementById("features-body");

function showError(message) {
  errorBanner.textContent = message;
  errorBanner.classList.remove("hidden");
}

function clearError() {
  errorBanner.textContent = "";
  errorBanner.classList.add("hidden");
}

function barColor(verdict) {
  if (verdict === "Phishing") return "#ef4444";
  if (verdict === "Suspicious") return "#f59e0b";
  return "#22c55e";
}

function renderResult(data) {
  const verdictKey = data.verdict.toLowerCase();
  verdictPill.textContent = data.verdict;
  verdictPill.className = `verdict-pill ${verdictKey}`;
  resultUrl.textContent = data.normalized_url;
  phishScore.textContent = `${data.phishing_probability}%`;

  riskBar.style.width = `${Math.max(data.phishing_probability, 3)}%`;
  riskBar.style.background = barColor(data.verdict);

  confidenceVal.textContent = `${data.confidence}%`;
  modelName.textContent = data.model_name;

  signalsList.innerHTML = "";
  for (const sig of data.signals) {
    const li = document.createElement("li");
    li.className = `signal-item ${sig.severity}`;
    const title = document.createElement("strong");
    title.textContent = sig.label;
    const detail = document.createElement("span");
    detail.textContent = sig.detail;
    li.appendChild(title);
    li.appendChild(detail);
    signalsList.appendChild(li);
  }

  featuresBody.innerHTML = "";
  for (const [key, value] of Object.entries(data.features)) {
    const tr = document.createElement("tr");
    const tdKey = document.createElement("td");
    tdKey.textContent = key;
    const tdVal = document.createElement("td");
    tdVal.textContent = String(value);
    tr.appendChild(tdKey);
    tr.appendChild(tdVal);
    featuresBody.appendChild(tr);
  }

  resultSection.classList.remove("hidden");
}

async function analyzeUrl(url) {
  clearError();
  scanBtn.disabled = true;
  scanBtn.textContent = "Analyzing...";

  try {
    const response = await fetch("/api/predict", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url }),
    });
    const contentType = response.headers.get("content-type") || "";
    if (!contentType.includes("application/json")) {
      showError(
        `Unexpected response (HTTP ${response.status}). Make sure Flask is running ('python app.py') and open http://127.0.0.1:5000.`
      );
      return;
    }
    const payload = await response.json();
    if (!response.ok) {
      showError(payload.error || `Unable to analyze URL (HTTP ${response.status}).`);
      return;
    }
    renderResult(payload);
  } catch (err) {
    showError(
      "Could not reach the PhishGuard server. Run 'python app.py' in VS Code and open http://127.0.0.1:5000."
    );
  } finally {
    scanBtn.disabled = false;
    scanBtn.textContent = "Analyze URL";
  }
}

form.addEventListener("submit", (event) => {
  event.preventDefault();
  const url = urlInput.value.trim();
  if (!url) {
    showError("Please enter a URL to analyze.");
    return;
  }
  analyzeUrl(url);
});

document.querySelectorAll(".sample-chip").forEach((chip) => {
  chip.addEventListener("click", () => {
    const sample = chip.dataset.url || "";
    urlInput.value = sample;
    analyzeUrl(sample);
  });
});
