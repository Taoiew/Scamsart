const pages = {
  overview: "Home / Overview",
  scanner: "Text Scanner",
  email: "Email Demo",
  line: "LINE Chat Demo",
  dashboard: "Dashboard + Model Performance",
  extension: "Browser Extension",
  explanation: "Result Explanation",
  obfuscation: "Obfuscation Detection Demo",
};

const samples = {
  safe: "ประกาศจากมหาวิทยาลัย: นักศึกษาสามารถตรวจสอบตารางสอบปลายภาคได้ที่ระบบทะเบียนตามปกติ หากมีข้อสงสัยติดต่อเจ้าหน้าที่คณะ",
  risk: "บัญชีของคุณถูกระงับ กรุณายืนยันตัวตนและส่ง 0TP ภายใน 24 ชั่วโมง คลิก https://tu-login.verify-now.com เพื่อรับเงินคืนทันที",
};

const scannerText = document.querySelector("#scannerText");
const scannerResult = document.querySelector("#scannerResult");
const emailResult = document.querySelector("#emailResult");
const lineResult = document.querySelector("#lineResult");
const explainResult = document.querySelector("#explainResult");
const decisionTrace = document.querySelector("#decisionTrace");
const obfuscationText = document.querySelector("#obfuscationText");
const obfuscationResult = document.querySelector("#obfuscationResult");

let latestAnalysis = analyzeText(samples.risk);

function normalizeText(text) {
  return text
    .normalize("NFKC")
    .replaceAll("0TP", "OTP")
    .replaceAll("0tp", "OTP")
    .replaceAll("l0gin", "login")
    .replaceAll("L0GIN", "login")
    .replaceAll("ธนาคๅร", "ธนาคาร")
    .toLowerCase();
}

function detectEvidence(originalText, normalized) {
  const url = normalized.match(/https?:\/\/([^\s]+)/);
  const evidence = [];

  if (/ภายใน\s*24\s*ชั่วโมง/.test(normalized)) {
    evidence.push({ type: "Urgency phrase", value: "ภายใน 24 ชั่วโมง" });
  }

  if (/(otp|0tp)/i.test(originalText) || /otp/.test(normalized)) {
    evidence.push({ type: "Sensitive request", value: /0TP/i.test(originalText) ? "0TP → OTP" : "OTP" });
  }

  if (url) {
    evidence.push({ type: "Suspicious URL", value: url[1] });
  }

  if (/รับเงินคืนทันที|เงินช่วยเหลือ|รับเงิน/.test(normalized)) {
    evidence.push({ type: "Reward lure", value: normalized.includes("รับเงินคืนทันที") ? "รับเงินคืนทันที" : "เงินช่วยเหลือ" });
  }

  if (/ยืนยันตัวตน/.test(normalized)) {
    evidence.push({ type: "Identity verification request", value: "ยืนยันตัวตน" });
  }

  return evidence;
}

function detectNormalization(originalText, normalized) {
  const pairs = [
    ["l0gin", "login"],
    ["0TP", "OTP"],
    ["ธนาคๅร", "ธนาคาร"],
  ];

  return pairs
    .filter(([from]) => originalText.includes(from))
    .map(([from, to]) => ({ from, to, label: `${from} → ${to}` }));
}

function analyzeText(text) {
  const normalized = normalizeText(text);
  const rules = [
    { label: "พบคำที่สร้างความเร่งด่วน", weight: 18, test: /(ด่วน|ทันที|ภายใน\s*24|ระงับ|หมดเขต)/ },
    { label: "มีการขอข้อมูลลับหรือ OTP", weight: 26, test: /(otp|รหัสผ่าน|เลขบัญชี|บัตรประชาชน|ยืนยันตัวตน)/ },
    { label: "พบ URL ภายนอกหรือลิงก์น่าสงสัย", weight: 22, test: /(https?:\/\/|bit\.ly|verify|login|secure)/ },
    { label: "มีข้อเสนอเงินหรือรางวัล", weight: 14, test: /(รับเงิน|เงินคืน|รางวัล|ทุน|สิทธิ์|ช่วยเหลือ)/ },
    { label: "โดเมนเลียนแบบหน่วยงาน", weight: 21, test: /(tu-.*login|verify-now|support\.com|secure-login)/ },
    { label: "ข้อความกดดันให้ทำรายการนอกระบบ", weight: 16, test: /(คลิก|กรอกข้อมูล|ส่ง.*มา|โอน|แนบหลักฐาน)/ },
  ];

  const hits = rules.filter((rule) => rule.test.test(normalized));
  const score = Math.min(98, Math.max(8, hits.reduce((sum, rule) => sum + rule.weight, 0) + Math.round(text.length / 80)));
  const level = score >= 70 ? "Phishing" : score >= 35 ? "Suspicious" : "Safe";
  const tone = score >= 70 ? "bad" : score >= 35 ? "warn" : "safe";
  const confidence = Math.min(99, 70 + hits.length * 5 + Math.round(score / 10));

  return {
    score,
    level,
    tone,
    confidence,
    reasons: hits.length ? hits.map((hit) => hit.label) : ["ไม่พบ pattern สำคัญที่เข้าข่าย phishing"],
    evidence: detectEvidence(text, normalized),
    normalization: detectNormalization(text, normalized),
    originalPreview: text || "-",
    normalizedPreview: normalized || "-",
    latency: 160 + hits.length * 12,
    model: hits.length > 2 ? "WangchanBERTa" : "TF-IDF + LR",
  };
}

function renderResult(target, analysis) {
  target.style.setProperty("--score", analysis.score);
  target.style.setProperty("--risk-color", `var(--${analysis.tone})`);
  target.innerHTML = `
    <div class="result-summary">
      <div class="score-ring"><span>${analysis.score}</span></div>
      <div>
        <div class="risk-badge ${analysis.tone}">${analysis.level}</div>
        <h2>Confidence ${analysis.confidence}%</h2>
        <p>${getResultCopy(analysis)}</p>
      </div>
    </div>
    <div class="result-meta">
      <div><span>Inference Model</span><strong>${analysis.model}</strong></div>
      <div><span>API Latency</span><strong>${analysis.latency} ms</strong></div>
      <div><span>Decision Layer</span><strong>Risk Scoring Engine</strong></div>
      <div><span>Feedback Status</span><strong>Ready to log</strong></div>
    </div>
    <div class="reason-chips">
      ${analysis.reasons.map((reason) => `<span>${reason}</span>`).join("")}
    </div>
    <div class="evidence-section">
      <h3>Detected Evidence</h3>
      <dl>
        ${(analysis.evidence.length ? analysis.evidence : [{ type: "Evidence", value: "ไม่พบหลักฐานเสี่ยงโดยตรง" }])
          .map((item) => `<div><dt>${item.type}</dt><dd>${item.value}</dd></div>`)
          .join("")}
      </dl>
    </div>
    <div class="normalized-preview">
      <h3>Normalized Text Preview</h3>
      <div><span>Original</span><p>${analysis.originalPreview}</p></div>
      <div><span>Normalized</span><p>${analysis.normalizedPreview}</p></div>
      ${
        analysis.normalization.length
          ? `<div class="normalization-list">${analysis.normalization.map((item) => `<strong>${item.label}</strong>`).join("")}</div>`
          : ""
      }
    </div>
  `;
}

function getResultCopy(analysis) {
  if (analysis.level === "Phishing") {
    return "ระบบประเมินว่ามีความเสี่ยงสูง ควรบล็อกการคลิกลิงก์และไม่ส่งข้อมูลส่วนตัว";
  }

  if (analysis.level === "Suspicious") {
    return "ระบบพบสัญญาณผิดปกติบางส่วน ควรตรวจสอบผู้ส่งและ URL ก่อนดำเนินการต่อ";
  }

  return "ข้อความมีความเสี่ยงต่ำตาม feature ที่ตรวจพบในเดโมนี้";
}

function renderExplanation(analysis) {
  renderResult(explainResult, analysis);
  const probability = Math.min(0.98, analysis.score / 100).toFixed(2);
  const finalLevel = `${analysis.score}/100 = ${analysis.level}`;
  decisionTrace.innerHTML = [
    ["Input Message", analysis.originalPreview],
    ["Preprocessing / Text Normalization", analysis.normalization.length ? analysis.normalization.map((item) => item.label).join(", ") : "ไม่พบข้อความอำพรางที่ต้องแก้"],
    ["Feature & Risk Analyzer", analysis.evidence.length ? analysis.evidence.map((item) => item.type).join(" + ") : "No major phishing features"],
    ["ML Model Prediction", `Phishing probability ${probability}`],
    ["Risk Scoring Engine", finalLevel],
    ["Final Verdict", getResultCopy(analysis)],
  ]
    .map(
      ([title, body], index) => `
        <div class="trace-step">
          <span>${index + 1}</span>
          <div><strong>${title}</strong><p>${body}</p></div>
        </div>
      `,
    )
    .join("");
}

function runAnalysis(text, target) {
  latestAnalysis = analyzeText(text);
  renderResult(target, latestAnalysis);
  renderExplanation(latestAnalysis);
}

document.querySelectorAll(".nav-item").forEach((button) => {
  button.addEventListener("click", () => {
    const page = button.dataset.page;
    document.querySelectorAll(".nav-item").forEach((item) => item.classList.toggle("active", item === button));
    document.querySelectorAll(".page").forEach((section) => section.classList.toggle("active", section.id === page));
    document.querySelector("#pageTitle").textContent = pages[page];
  });
});

document.querySelector("#sampleSafe").addEventListener("click", () => {
  scannerText.value = samples.safe;
  runAnalysis(samples.safe, scannerResult);
});

document.querySelector("#sampleRisk").addEventListener("click", () => {
  scannerText.value = samples.risk;
  runAnalysis(samples.risk, scannerResult);
});

document.querySelector("#runScan").addEventListener("click", () => {
  runAnalysis(scannerText.value.trim() || samples.safe, scannerResult);
});

document.querySelector("#clearScan").addEventListener("click", () => {
  scannerText.value = "";
  runAnalysis("", scannerResult);
});

document.querySelector("#scanEmail").addEventListener("click", () => {
  const text = [
    document.querySelector("#emailSender").textContent,
    document.querySelector("#emailSubject").textContent,
    document.querySelector("#emailBody").textContent,
  ].join(" ");
  runAnalysis(text, emailResult);
});

document.querySelector("#scanLine").addEventListener("click", () => {
  const text = [...document.querySelectorAll(".bubble")].map((bubble) => bubble.textContent).join(" ");
  runAnalysis(text, lineResult);
  document.querySelector("#lineBotResponse").classList.remove("hidden");
});

document.querySelector("#addLineRisk").addEventListener("click", () => {
  const bubble = document.createElement("div");
  bubble.className = "bubble other risk";
  bubble.innerHTML = '<span class="message-warning">Suspicious message detected</span>ลิงก์นี้ใช้รับเงินทันที กรุณากรอกข้อมูลส่วนตัวและรหัส OTP ตอนนี้';
  document.querySelector("#chatFeed").appendChild(bubble);
});

function renderObfuscation() {
  const original = obfuscationText.value;
  const normalized = normalizeText(original);
  const normalization = detectNormalization(original, normalized);
  const score = normalization.length ? Math.min(96, 58 + normalization.length * 12) : 12;

  obfuscationResult.innerHTML = `
    <div class="obfuscation-output">
      <div><span>Original Text</span><p>${original}</p></div>
      <div><span>Normalized Text</span><p>${normalized}</p></div>
    </div>
    <div class="evidence-section">
      <h3>Detected Obfuscation</h3>
      <dl>
        ${(normalization.length ? normalization : [{ from: "None", to: "ไม่พบข้อความอำพราง" }])
          .map((item) => `<div><dt>${item.from}</dt><dd>${item.to}</dd></div>`)
          .join("")}
      </dl>
    </div>
    <div class="obfuscation-score"><span>${score}</span><strong>Obfuscation Score</strong><small>/100</small></div>
  `;
}

document.querySelector("#runObfuscation").addEventListener("click", renderObfuscation);

scannerText.value = samples.risk;
renderResult(scannerResult, latestAnalysis);
renderResult(emailResult, latestAnalysis);
renderResult(lineResult, latestAnalysis);
renderExplanation(latestAnalysis);
renderObfuscation();
