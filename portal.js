/* ==========================================================================
   AEGIS Cyber Defence Portal Controller
   Handles Navigation, 3D Scenes, Auth+2FA, Phase 1 & Phase 2 Flows, Tools
   ========================================================================== */
(function () {
  const STORE_KEY = 'aegis_portal_state_v1';

  const QUIZ_QUESTIONS = [
    {
      id: 'Q1',
      prompt: 'A stranger sends a UPI QR code saying "Scan and enter your PIN to receive ₹2,500 cashback." What is true?',
      options: [
        'Entering your UPI PIN is required to receive refunds',
        'Scanning a QR & entering PIN only SENDS money — never receives money',
        'It is safe if the display name says Official Cashback'
      ],
      answer: 1,
      explain: 'UPI QR codes with PIN entry always debit money from your account; receiving money never requires scanning a QR or entering a PIN.'
    },
    {
      id: 'Q2',
      prompt: 'An authentic bank security email says "URGENT: Verify your account on sbi.co.in (we never ask for OTP)." Why might a rule-based checker flag it?',
      options: [
        'Because rule-based checkers match urgency/account keywords without full context (False Positive)',
        'Because https://sbi.co.in is always malware',
        'Because legitimate banks never send security emails'
      ],
      answer: 0,
      explain: 'Rule-based engines rely on keyword patterns ("urgent", "verify account"), causing false positives that require human review.'
    },
    {
      id: 'Q3',
      prompt: 'In the J.A.R.V.I.S. vs U.L.T.R.O.N. Digital Defence Protocol, where should an INCONCLUSIVE report stay?',
      options: [
        'Moved to J.A.R.V.I.S. Cleared immediately',
        'Deleted from the system',
        'Kept unresolved under U.L.T.R.O.N. until verified'
      ],
      answer: 2,
      explain: 'Only reports manually classified as Legitimate move to J.A.R.V.I.S.; Suspicious and Inconclusive reports stay under U.L.T.R.O.N.'
    },
    {
      id: 'Q4',
      prompt: 'Which email header result strongly indicates sender spoofing?',
      options: [
        'SPF=pass, DKIM=pass, DMARC=pass',
        'From: support@mybank.com while Reply-To: attacker@freehost.xyz and DMARC=fail',
        'Multiple Received headers from the same mail cluster'
      ],
      answer: 1,
      explain: 'Mismatched From vs Reply-To/Return-Path paired with DMARC=fail is a classic indicator of email spoofing.'
    },
    {
      id: 'Q5',
      prompt: 'Which password practice gives the strongest protection against brute-force attacks?',
      options: [
        'Using P@ssw0rd123 everywhere',
        'A unique 16+ character random passphrase with 2FA enabled',
        'Changing Password1 to Password2 every month'
      ],
      answer: 1,
      explain: 'Length + uniqueness + Two-Factor Authentication dramatically increases entropy and blocks credential stuffing.'
    }
  ];

  const LEARNING_EXAMPLES = [
    {
      title: 'Phishing Trap: Fake KYC + Remote App',
      sample: 'URGENT: Your bank account will be blocked in 2 hours! Update KYC at http://bit.ly/kyc-fix and install AnyDesk.',
      automated: 'HIGH RISK (94/100)',
      actual: 'CONFIRMED PHISHING (U.L.T.R.O.N.)',
      why: 'Combines artificial panic, shortened URL, KYC lure, and remote screen-share app.'
    },
    {
      title: 'False Positive: Authentic Official Alert',
      sample: 'URGENT: Security certificate renewal notice. Verify your login status at https://sbi.co.in/security. Note: Bank never asks for OTP or PIN.',
      automated: 'HIGH RISK (54/100 — False Positive)',
      actual: 'LEGITIMATE (Cleared to J.A.R.V.I.S.)',
      why: 'Triggered urgency/verify rules, but uses an official domain and explicitly warns against sharing OTPs.'
    },
    {
      title: 'Payment Scam: UPI Collect QR',
      sample: 'upi://pay?pa=refund-desk@ybl&pn=Cashback%20Helpdesk&tn=Claim%20Reward',
      automated: 'HIGH RISK (78/100)',
      actual: 'SUSPICIOUS QR FRAUD (U.L.T.R.O.N.)',
      why: 'Refunds never require paying via QR; no locked amount and deceptive helpdesk VPA.'
    }
  ];

  function defaultState() {
    return {
      currentUser: { id: 'U-101', name: 'Guest Explorer', email: 'guest@aegis.local', role: 'Reviewer', twoFA: true, verified2FA: true },
      pending2FAUser: null,
      activeTotp: '482910',
      users: [
        { id: 'U-101', name: 'Aarav Sharma', email: 'aarav@aegis.local', role: 'Citizen', twoFA: true, status: 'Active' },
        { id: 'U-102', name: 'Maya Verma', email: 'maya.reviewer@aegis.local', role: 'Reviewer', twoFA: true, status: 'Active' },
        { id: 'U-103', name: 'Cmdr. Vikram', email: 'admin@aegis.local', role: 'Admin', twoFA: true, status: 'Active' }
      ],
      reports: [
        {
          id: 'CYB-2026-1001',
          createdAt: '2026-12-10 08:45',
          category: 'False Positive Escalation',
          channel: 'Email',
          suspect: 'security@sbi.co.in',
          loss: '₹0',
          content: 'URGENT: Your corporate banking certificate requires review within 24 hours. Please verify your account status directly at https://sbi.co.in/security. Bank never asks for OTP, PIN, or password.',
          automatedScore: 76,
          automatedVerdict: 'FLAGGED_HIGH_RISK',
          indicators: ['Urgency / Panic Trigger (urgent, within 24 hours)', 'Credential / KYC Solicitation (verify your account)'],
          reviewRequested: true,
          manualVerdict: 'PENDING',
          reviewReason: '',
          reviewedBy: '',
          defenceZone: 'ULTRON'
        },
        {
          id: 'CYB-2026-1002',
          createdAt: '2026-12-10 08:10',
          category: 'Phishing / Spoofed Message',
          channel: 'SMS',
          suspect: 'http://bit.ly/kyc-fast-update',
          loss: '₹12,500',
          content: 'Action Required: Your KYC is blocked! Click http://bit.ly/kyc-fast-update and share OTP + AnyDesk code immediately.',
          automatedScore: 94,
          automatedVerdict: 'FLAGGED_HIGH_RISK',
          indicators: ['Urgency Trigger', 'Credential/OTP Solicitation', 'Shortened URL', 'Remote Access Tool (AnyDesk)'],
          reviewRequested: false,
          manualVerdict: 'SUSPICIOUS',
          reviewReason: 'Confirmed credential-harvesting shortlink + AnyDesk remote takeover attempt.',
          reviewedBy: 'Maya Verma (Reviewer)',
          defenceZone: 'ULTRON'
        },
        {
          id: 'CYB-2026-1003',
          createdAt: '2026-12-10 07:50',
          category: 'Identity Theft / Account Takeover',
          channel: 'Email',
          suspect: 'alerts-it-dept@unknown-relay.net',
          loss: '₹0',
          content: 'Unusual login detected from external IP. Contact IT helpdesk if this was not initiated by you.',
          automatedScore: 34,
          automatedVerdict: 'FLAGGED_SUSPICIOUS',
          indicators: ['Untrusted Relay Pattern'],
          reviewRequested: true,
          manualVerdict: 'INCONCLUSIVE',
          reviewReason: 'Original SMTP headers incomplete; awaiting internal IT verification. Kept unresolved under U.L.T.R.O.N.',
          reviewedBy: 'Maya Verma (Reviewer)',
          defenceZone: 'ULTRON'
        },
        {
          id: 'CYB-2026-1004',
          createdAt: '2026-12-10 07:15',
          category: 'False Positive Escalation',
          channel: 'University Mail',
          suspect: 'https://portal.iitb.ac.in',
          loss: '₹0',
          content: 'Action Required: Verify your semester exam seat allocation at https://portal.iitb.ac.in before Friday. We never ask for passwords via email.',
          automatedScore: 54,
          automatedVerdict: 'FLAGGED_HIGH_RISK',
          indicators: ['Urgency Trigger (Action Required)', 'Credential / Account Keyword'],
          reviewRequested: true,
          manualVerdict: 'LEGITIMATE',
          reviewReason: 'Verified authentic .ac.in academic domain and valid student circular; cleared as False Positive.',
          reviewedBy: 'Maya Verma (Reviewer)',
          defenceZone: 'JARVIS'
        }
      ],
      quizAnswers: {},
      quizHistory: [
        { date: '2026-12-09 18:20', score: 4, total: 5, percent: 80, badge: 'Cyber Defender' }
      ],
      volunteers: [
        { name: 'Riya Nair', skill: 'UPI & Payment Fraud Awareness', region: 'Bengaluru', points: 420 },
        { name: 'Kabir Mehta', skill: 'Email Header Forensics', region: 'Mumbai', points: 360 }
      ],
      feedbacks: [
        { name: 'Ananya', rating: 5, message: 'Love how J.A.R.V.I.S. vs U.L.T.R.O.N. keeps automated flags transparent!', date: '2026-12-09' }
      ],
      auditLog: [
        '08:45 • Automated Rule Engine flagged CYB-2026-1001 (Score 76/100); user requested manual review.',
        '08:12 • Reviewer Maya Verma classified CYB-2026-1002 as SUSPICIOUS under U.L.T.R.O.N.',
        '07:55 • Reviewer Maya Verma marked CYB-2026-1003 INCONCLUSIVE (unresolved under U.L.T.R.O.N.).',
        '07:20 • Reviewer Maya Verma cleared false positive CYB-2026-1004 → moved to J.A.R.V.I.S.'
      ]
    };
  }

  let state = loadState();
  let lastCheckerResult = null;

  function loadState() {
    try {
      const raw = localStorage.getItem(STORE_KEY);
      if (raw) return JSON.parse(raw);
    } catch (_) {}
    return defaultState();
  }

  function saveState() {
    localStorage.setItem(STORE_KEY, JSON.stringify(state));
  }

  function toast(msg) {
    const box = document.getElementById('toast-box');
    if (!box) return;
    const div = document.createElement('div');
    div.className = 'toast';
    div.textContent = msg;
    box.appendChild(div);
    setTimeout(() => div.remove(), 4200);
  }

  function escapeHtml(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  /* ---------------- Navigation & 3D Scene Switching ---------------- */
  window.navigate = function (viewId) {
    const target = document.getElementById(`view-${viewId}`) ? viewId : 'dashboard';
    document.querySelectorAll('.view-section').forEach((s) => s.classList.remove('active'));
    document.getElementById(`view-${target}`).classList.add('active');

    document.querySelectorAll('.sidebar .nav-item').forEach((n) => {
      n.classList.toggle('active', n.dataset.view === target);
    });

    if (window.location.hash !== `#${target}`) {
      history.replaceState(null, '', `#${target}`);
    }

    // Switch 3D background per page
    AegisBG3D.setScene(target);

    // Close mobile sidebar
    document.getElementById('portal-sidebar')?.classList.remove('open');

    // Render view data
    renderView(target);
  };

  function renderView(viewId) {
    updateSessionPill();
    if (viewId === 'dashboard') renderDashboard();
    else if (viewId === 'defence') renderDefenceBoard();
    else if (viewId === 'riskboard') renderRiskBoard();
    else if (viewId === 'tracking') renderTracking();
    else if (viewId === 'learning') renderLearning();
    else if (viewId === 'volunteer') renderVolunteers();
    else if (viewId === 'login') renderLoginView();
    else if (viewId === 'admin') renderAdmin();
    else if (viewId === 'help') renderFeedbacks();
  }

  function updateSessionPill() {
    const pill = document.getElementById('session-user-pill');
    if (!pill) return;
    const u = state.currentUser;
    pill.textContent = `👤 ${u.name} (${u.role})${u.twoFA ? ' • 2FA✓' : ''}`;
  }

  /* ---------------- 1. Dashboard ---------------- */
  function renderDashboard() {
    const total = state.reports.length;
    const jarvisCount = state.reports.filter((r) => r.defenceZone === 'JARVIS').length;
    const ultronCount = state.reports.filter((r) => r.defenceZone === 'ULTRON').length;
    const pendingCount = state.reports.filter((r) => r.manualVerdict === 'PENDING').length;

    document.getElementById('dashboard-kpis').innerHTML = `
      <div class="card kpi-card"><span class="kpi-label">Total Flagged &amp; Reported</span><span class="kpi-value">${total}</span><span class="small muted">Automated + Citizen submissions</span></div>
      <div class="card kpi-card"><span class="kpi-label">🟢 J.A.R.V.I.S. Cleared</span><span class="kpi-value" style="color:#34d399;">${jarvisCount}</span><span class="small muted">Verified false-positives rescued</span></div>
      <div class="card kpi-card"><span class="kpi-label">🔴 U.L.T.R.O.N. Active</span><span class="kpi-value" style="color:#f87171;">${ultronCount}</span><span class="small muted">Suspicious &amp; inconclusive items</span></div>
      <div class="card kpi-card"><span class="kpi-label">⚖️ Awaiting Human Review</span><span class="kpi-value" style="color:#fbbf24;">${pendingCount}</span><span class="small muted">False-positive review queue</span></div>
    `;

    const threatPct = total ? Math.round((ultronCount / total) * 100) : 0;
    const levelLabel = threatPct >= 65 ? 'ELEVATED (U.L.T.R.O.N. ALERT)' : threatPct >= 35 ? 'MODERATE' : 'GUARDED (J.A.R.V.I.S. STABLE)';
    document.getElementById('dash-threat-gauge').innerHTML = `
      <div class="flex-row mb-1" style="justify-content:space-between;">
        <strong>Overall Threat Indicator: ${levelLabel}</strong>
        <span class="mono">${threatPct}% Active</span>
      </div>
      <div class="progress-track mb-2"><div class="progress-fill" style="width:${threatPct}%; background:linear-gradient(90deg,#10b981,#f59e0b,#ef4444);"></div></div>
      <p class="small muted">Cleared reports automatically transition to <strong>J.A.R.V.I.S.</strong> while retaining original automated risk scores for full audit transparency.</p>
    `;

    const latestQuiz = state.quizHistory[0];
    document.getElementById('dash-learning-snapshot').innerHTML = `
      <div class="flex-row mb-1" style="justify-content:space-between;">
        <strong>Quizzes Completed: ${state.quizHistory.length}</strong>
        <span class="badge badge-safe">${latestQuiz ? `Latest: ${latestQuiz.percent}%` : 'Not Started'}</span>
      </div>
      <div class="progress-track mb-2"><div class="progress-fill" style="width:${latestQuiz ? latestQuiz.percent : 0}%;"></div></div>
      <p class="small muted">Practice identifying phishing vs false positives in the Learning Center to earn Defender badges.</p>
    `;

    document.getElementById('dash-recent-reports').innerHTML = buildReportsTable(state.reports.slice(0, 5), true);
  }

  /* ---------------- 2. J.A.R.V.I.S. vs U.L.T.R.O.N. Defence Protocol ---------------- */
  function renderDefenceBoard() {
    const jarvis = state.reports.filter((r) => r.defenceZone === 'JARVIS');
    const ultron = state.reports.filter((r) => r.defenceZone === 'ULTRON');
    const total = Math.max(state.reports.length, 1);
    const threatPct = Math.round((ultron.length / total) * 100);

    document.getElementById('jarvis-count-badge').textContent = `${jarvis.length} Cleared`;
    document.getElementById('ultron-count-badge').textContent = `${ultron.length} Active / Unresolved`;

    document.getElementById('defence-threat-banner').innerHTML = `
      <div class="flex-row" style="justify-content:space-between;">
        <div>
          <strong>Overall Defence Threat Indicator</strong>
          <div class="small muted">J.A.R.V.I.S. Cleared: ${jarvis.length} • U.L.T.R.O.N. Suspicious/Unresolved: ${ultron.length}</div>
        </div>
        <span class="badge ${threatPct >= 50 ? 'badge-ultron' : 'badge-jarvis'}">${threatPct}% Threat Load</span>
      </div>
      <div class="progress-track mt-1"><div class="progress-fill" style="width:${threatPct}%; background:linear-gradient(90deg,#10b981,#f59e0b,#ef4444);"></div></div>
    `;

    document.getElementById('jarvis-panel-list').innerHTML = jarvis.length
      ? jarvis.map((r) => renderDefenceCard(r)).join('')
      : '<p class="small muted">No cleared reports yet. Review a false-positive report and mark it Legitimate to move it here.</p>';

    document.getElementById('ultron-panel-list').innerHTML = ultron.length
      ? ultron.map((r) => renderDefenceCard(r)).join('')
      : '<p class="small muted">All threats cleared! U.L.T.R.O.N. queue is empty.</p>';
  }

  function renderDefenceCard(r) {
    const manualBadge = r.manualVerdict === 'LEGITIMATE'
      ? '<span class="badge badge-jarvis">Manual: LEGITIMATE</span>'
      : r.manualVerdict === 'SUSPICIOUS'
        ? '<span class="badge badge-ultron">Manual: SUSPICIOUS</span>'
        : r.manualVerdict === 'INCONCLUSIVE'
          ? '<span class="badge badge-inconclusive">Manual: INCONCLUSIVE (Unresolved)</span>'
          : '<span class="badge badge-warn">Manual: Awaiting Review</span>';

    return `
      <div class="defence-item">
        <div class="flex-row" style="justify-content:space-between;">
          <strong class="mono">${escapeHtml(r.id)} • ${escapeHtml(r.category)}</strong>
          ${manualBadge}
        </div>
        <p class="small mt-1 mb-1">${escapeHtml(r.content)}</p>
        <div class="compare-box">
          <div>
            <div class="small muted">🤖 Original Automated Result</div>
            <strong class="small" style="color:#fbbf24;">${escapeHtml(r.automatedVerdict)} (${r.automatedScore}/100)</strong>
          </div>
          <div>
            <div class="small muted">👤 Manual Reviewer Decision</div>
            <strong class="small">${escapeHtml(r.manualVerdict)}${r.reviewedBy ? ` by ${escapeHtml(r.reviewedBy)}` : ''}</strong>
          </div>
        </div>
        ${r.reviewReason ? `<div class="small muted mt-1"><strong>Recorded Reason:</strong> ${escapeHtml(r.reviewReason)}</div>` : ''}
        <div class="flex-row mt-1">
          <button class="btn btn-sm btn-primary" onclick="openReviewModal('${r.id}')">⚖️ Classify / Review</button>
          ${!r.reviewRequested ? `<button class="btn btn-sm" onclick="requestReportReview('${r.id}')">🙋 Request Review</button>` : '<span class="badge badge-info">Review Requested</span>'}
        </div>
      </div>
    `;
  }

  window.runFalsePositiveDemo = function () {
    // Ensure CYB-2026-1001 exists and starts in U.L.T.R.O.N. as flagged by automated rules
    let fp = state.reports.find((r) => r.id === 'CYB-2026-1001');
    if (!fp) {
      fp = defaultState().reports[0];
      state.reports.unshift(fp);
    }
    fp.automatedScore = 76;
    fp.automatedVerdict = 'FLAGGED_HIGH_RISK';
    fp.reviewRequested = true;
    fp.manualVerdict = 'PENDING';
    fp.reviewReason = '';
    fp.defenceZone = 'ULTRON';
    state.auditLog.unshift(`${new Date().toTimeString().slice(0, 5)} • Demo started: CYB-2026-1001 (legitimate bank notice) flagged by automated rules & placed under U.L.T.R.O.N.`);
    saveState();

    navigate('defence');
    toast('Demo Ready: CYB-2026-1001 is flagged in U.L.T.R.O.N. Classify it as Legitimate to move it to J.A.R.V.I.S.!');
    setTimeout(() => {
      openReviewModal('CYB-2026-1001');
      document.getElementById('rev-verdict').value = 'LEGITIMATE';
      document.getElementById('rev-reason').value = 'Verified authentic https://sbi.co.in domain and anti-OTP disclaimer. Automated checker produced a false positive on urgency keywords.';
    }, 350);
  };

  /* ---------------- 3. Risk Board ---------------- */
  function renderRiskBoard() {
    const high = state.reports.filter((r) => r.automatedScore >= 55).length;
    const fpCount = state.reports.filter((r) => r.manualVerdict === 'LEGITIMATE').length;
    const inconclusive = state.reports.filter((r) => r.manualVerdict === 'INCONCLUSIVE').length;

    document.getElementById('riskboard-content').innerHTML = `
      <div class="grid grid-3 mb-2">
        <div class="card kpi-card"><span class="kpi-label">Automated High-Risk Flags</span><span class="kpi-value" style="color:#f87171;">${high}</span><span class="small muted">Rule score ≥ 55/100</span></div>
        <div class="card kpi-card"><span class="kpi-label">Confirmed False Positives</span><span class="kpi-value" style="color:#34d399;">${fpCount}</span><span class="small muted">Corrected via human review</span></div>
        <div class="card kpi-card"><span class="kpi-label">Unresolved / Inconclusive</span><span class="kpi-value" style="color:#fbbf24;">${inconclusive}</span><span class="small muted">Held under U.L.T.R.O.N.</span></div>
      </div>
      <div class="card">
        <div class="card-header"><h2 class="card-title">🛰️ IBM Threat Intelligence &amp; Active Indicator Matrix</h2><span class="badge badge-info">IBM NLU Compatible</span></div>
        <table>
          <thead><tr><th>Indicator ID</th><th>Signal</th><th>Trigger Pattern</th><th>Limitation / False Positive Risk</th></tr></thead>
          <tbody>
            <tr><td class="mono">R-URGENCY</td><td><span class="badge badge-warn">Medium/High</span></td><td>"urgent", "within 24 hours", "blocked"</td><td>High false-positive rate on legitimate IT &amp; bank alerts</td></tr>
            <tr><td class="mono">R-CREDENTIAL</td><td><span class="badge badge-high">High</span></td><td>"KYC", "OTP", "verify account"</td><td>Triggered by official compliance notices unless domain-checked</td></tr>
            <tr><td class="mono">R-SHORTLINK</td><td><span class="badge badge-high">High</span></td><td>bit.ly, tinyurl.com, rb.gy</td><td>Low false-positive rate in banking contexts</td></tr>
            <tr><td class="mono">R-REMOTE</td><td><span class="badge badge-ultron">Critical</span></td><td>AnyDesk, TeamViewer, QuickSupport</td><td>Almost always malicious in unsolicited customer support texts</td></tr>
          </tbody>
        </table>
      </div>
    `;
  }

  /* ---------------- 4. Suspicious Activity Checker ---------------- */
  window.loadCheckerPreset = function (type) {
    const input = document.getElementById('checker-input');
    const channel = document.getElementById('checker-channel');
    if (type === 'false_positive') {
      channel.value = 'Email';
      input.value = 'URGENT: Your SBI corporate security certificate expires within 24 hours. Verify your account status at https://sbi.co.in/security. Note: SBI never asks for OTP, PIN, or password.';
    } else if (type === 'phishing') {
      channel.value = 'SMS / WhatsApp';
      input.value = 'FINAL WARNING: Your KYC is blocked! Verify your account immediately at http://bit.ly/kyc-fix and share OTP + AnyDesk code to claim refund.';
    } else {
      channel.value = 'Email';
      input.value = 'Hi team, here is the agenda for Friday morning sprint planning at 10:00 AM.';
    }
    runSuspiciousCheck();
  };

  window.runSuspiciousCheck = async function () {
    const text = document.getElementById('checker-input').value;
    const channel = document.getElementById('checker-channel').value;
    const engine = document.getElementById('checker-engine').value;

    const apiRes = await AegisEngine.tryBackendAnalyze({ text, channel, engine });
    const res = apiRes || AegisEngine.analyzeContent(text, channel, engine);
    lastCheckerResult = { text, ...res };

    const badgeClass = res.riskLevel === 'HIGH' ? 'badge-high' : res.riskLevel === 'MEDIUM' ? 'badge-warn' : 'badge-safe';
    const indicatorsHtml = res.indicators.length
      ? res.indicators.map((ind) => `
          <div class="defence-item">
            <div class="flex-row" style="justify-content:space-between;">
              <strong>${escapeHtml(ind.title)}</strong>
              <span class="badge ${ind.severity === 'HIGH' ? 'badge-high' : 'badge-warn'}">+${ind.weight} pts</span>
            </div>
            <div class="small mt-1">Matched: <code class="mono">${escapeHtml(ind.matched)}</code></div>
            <div class="small muted mt-1">${escapeHtml(ind.explanation)}</div>
          </div>
        `).join('')
      : '<div class="defence-item"><strong style="color:#34d399;">No risk rules triggered.</strong></div>';

    document.getElementById('checker-result-card').innerHTML = `
      <div class="card-header">
        <h2 class="card-title">Explained Risk Indicators</h2>
        <span class="badge ${badgeClass}">${res.riskLevel} (${res.score}/100)</span>
      </div>
      <div class="progress-track mb-2"><div class="progress-fill" style="width:${res.score}%; background:${res.score >= 55 ? '#ef4444' : res.score >= 25 ? '#f59e0b' : '#10b981'};"></div></div>
      <p class="small"><strong>Automated Verdict:</strong> ${escapeHtml(res.automatedVerdict)}</p>
      <p class="small muted">${escapeHtml(res.ibmNluNote)}</p>
      ${res.falsePositiveHint ? '<div class="defence-item" style="border-color:#f59e0b;"><strong style="color:#fbbf24;">⚠️ Possible False Positive Detected</strong><div class="small muted">Automated keywords matched, but institutional domain / anti-fraud warning is present.</div></div>' : ''}
      ${indicatorsHtml}
      <div class="flex-row mt-2">
        <button class="btn btn-danger btn-sm" onclick="escalateCheckerResult(false)">🚨 Report as Fraud</button>
        <button class="btn btn-warn btn-sm" onclick="escalateCheckerResult(true)">🙋 Flagged Wrongly? Request Human Review</button>
      </div>
    `;
  };

  window.escalateCheckerResult = function (isReviewRequest) {
    if (!lastCheckerResult || !lastCheckerResult.text.trim()) {
      toast('Analyze a message first.');
      return;
    }
    const id = 'CYB-2026-' + Math.floor(1005 + Math.random() * 8900);
    const rep = {
      id,
      createdAt: new Date().toISOString().slice(0, 16).replace('T', ' '),
      category: isReviewRequest ? 'False Positive Escalation' : 'Suspicious Activity Report',
      channel: lastCheckerResult.channel,
      suspect: 'Submitted from Checker',
      loss: '₹0',
      content: lastCheckerResult.text,
      automatedScore: lastCheckerResult.score,
      automatedVerdict: lastCheckerResult.automatedVerdict,
      indicators: lastCheckerResult.indicators.map((i) => i.title),
      reviewRequested: isReviewRequest,
      manualVerdict: 'PENDING',
      reviewReason: '',
      reviewedBy: '',
      defenceZone: 'ULTRON'
    };
    state.reports.unshift(rep);
    state.auditLog.unshift(`${new Date().toTimeString().slice(0, 5)} • Created ${id} (${isReviewRequest ? 'User requested review' : 'Fraud report'}) — Auto score ${rep.automatedScore}/100.`);
    saveState();
    toast(isReviewRequest ? `Case ${id} created & sent for Human Review!` : `Fraud Report ${id} logged under U.L.T.R.O.N.`);
    navigate('tracking');
  };

  /* ---------------- 5. QR Scanner ---------------- */
  window.loadQrPreset = function (kind) {
    const el = document.getElementById('qr-payload');
    if (kind === 'scam_upi') el.value = 'upi://pay?pa=cashback-kyc@ybl&pn=Official%20Refund%20Helpdesk&tn=Claim%20Rs%204999';
    else if (kind === 'phish_url') el.value = 'http://bit.ly/verify-bank-kyc-now';
    else el.value = 'upi://pay?pa=campusbookshop@okicici&pn=Campus%20Bookstore&am=350.00&cu=INR';
    runQrAnalysis();
  };

  window.handleQrImageUpload = function (ev) {
    const file = ev.target.files?.[0];
    if (!file) return;
    const url = URL.createObjectURL(file);
    document.getElementById('qr-image-preview').innerHTML = `
      <div class="defence-item">
        <img src="${url}" alt="Uploaded QR" style="max-height:140px; border-radius:8px; display:block; margin-bottom:8px;" />
        <div class="small muted">Image loaded (${escapeHtml(file.name)}). Paste decoded URI above or click Scan to inspect payload metadata.</div>
      </div>
    `;
  };

  window.runQrAnalysis = function () {
    const payload = document.getElementById('qr-payload').value;
    const res = AegisEngine.analyzeQrPayload(payload);
    const badge = res.riskLevel === 'HIGH' ? 'badge-high' : res.riskLevel === 'MEDIUM' ? 'badge-warn' : 'badge-safe';
    document.getElementById('qr-result-card').innerHTML = `
      <div class="card-header">
        <h2 class="card-title">QR Security Verdict</h2>
        <span class="badge ${badge}">${res.riskLevel} (${res.score}/100)</span>
      </div>
      <div class="defence-item small">
        <div><strong>Type:</strong> ${escapeHtml(res.parsed.type || 'Unknown')}</div>
        ${res.parsed.pa ? `<div><strong>Payee VPA:</strong> <span class="mono">${escapeHtml(res.parsed.pa)}</span></div>` : ''}
        ${res.parsed.pn ? `<div><strong>Display Name:</strong> ${escapeHtml(res.parsed.pn)}</div>` : ''}
        ${res.parsed.am ? `<div><strong>Amount:</strong> ${escapeHtml(res.parsed.am)}</div>` : ''}
      </div>
      ${res.findings.map((f) => `<div class="defence-item small">• ${escapeHtml(f)}</div>`).join('')}
    `;
  };

  /* ---------------- 6. Email Header Analyzer ---------------- */
  window.loadEmailPreset = function (kind) {
    const el = document.getElementById('email-header-input');
    if (kind === 'spoofed') {
      el.value = [
        'From: "HDFC Security Desk" <security@hdfcbank.com>',
        'Reply-To: claim-desk@mail-verify-zone.xyz',
        'Return-Path: <bounce@spoofer-node.ru>',
        'Received: from unknown-host (185.220.101.9) by mx.example.com',
        'Authentication-Results: spf=fail dkim=fail dmarc=fail'
      ].join('\n');
    } else {
      el.value = [
        'From: "GitHub Security" <noreply@github.com>',
        'Reply-To: noreply@github.com',
        'Return-Path: <bounce@github.com>',
        'Received: from smtp.github.com (192.30.252.1) by mx.example.com',
        'Authentication-Results: spf=pass dkim=pass dmarc=pass'
      ].join('\n');
    }
    runEmailAnalysis();
  };

  window.runEmailAnalysis = function () {
    const raw = document.getElementById('email-header-input').value;
    const res = AegisEngine.analyzeEmailHeaders(raw);
    const badge = res.score >= 50 ? 'badge-high' : res.score >= 20 ? 'badge-warn' : 'badge-safe';
    document.getElementById('email-result-card').innerHTML = `
      <div class="card-header">
        <h2 class="card-title">Header Forensics Report</h2>
        <span class="badge ${badge}">${escapeHtml(res.verdict)} (${res.score}/100)</span>
      </div>
      <div class="defence-item small mono">
        <div>From: ${escapeHtml(res.fields.from || '-')}</div>
        <div>Reply-To: ${escapeHtml(res.fields.replyTo || '-')}</div>
        <div>Return-Path: ${escapeHtml(res.fields.returnPath || '-')}</div>
        <div>Routing Hops: ${res.fields.receivedCount}</div>
      </div>
      ${res.issues.map((i) => `<div class="defence-item small">• ${escapeHtml(i)}</div>`).join('')}
    `;
  };

  /* ---------------- 7. Local Password Checker ---------------- */
  window.evaluatePasswordLocal = function () {
    const pw = document.getElementById('pw-input').value;
    const res = AegisEngine.evaluatePassword(pw);
    const color = res.score >= 80 ? '#10b981' : res.score >= 50 ? '#3b82f6' : res.score >= 30 ? '#f59e0b' : '#ef4444';

    document.getElementById('pw-meter-area').innerHTML = `
      <div class="flex-row mb-1" style="justify-content:space-between;">
        <strong>${escapeHtml(res.label)}</strong>
        <span class="mono small">${res.entropy} bits • Est. crack: ${escapeHtml(res.crackTime)}</span>
      </div>
      <div class="progress-track"><div class="progress-fill" style="width:${res.score}%; background:${color};"></div></div>
    `;

    document.getElementById('pw-checklist-card').innerHTML = `
      <div class="card-header"><h2 class="card-title">Security &amp; Entropy Breakdown</h2><span class="badge badge-info">100% Local</span></div>
      ${res.checks.map((c) => `<div class="defence-item small">${c.ok ? '✅' : '❌'} ${escapeHtml(c.text)}</div>`).join('')}
      ${res.warnings.map((w) => `<div class="defence-item small" style="border-color:#ef4444;">⚠️ ${escapeHtml(w)}</div>`).join('')}
    `;
  };

  window.togglePwVisibility = function () {
    const inp = document.getElementById('pw-input');
    inp.type = inp.type === 'password' ? 'text' : 'password';
  };

  window.generateStrongPassphrase = function () {
    const words = ['Nova', 'Cipher', 'Vault', 'Shield', 'Quantum', 'Beacon', 'Falcon', 'Matrix', 'Orbit', 'Pulse'];
    const arr = new Uint32Array(4);
    crypto.getRandomValues(arr);
    const pass = `${words[arr[0] % words.length]}-${words[arr[1] % words.length]}-${(arr[2] % 900) + 100}!${words[arr[3] % words.length]}`;
    const inp = document.getElementById('pw-input');
    inp.type = 'text';
    inp.value = pass;
    evaluatePasswordLocal();
    toast('Strong passphrase generated locally!');
  };

  window.copyGeneratedPw = function () {
    const val = document.getElementById('pw-input').value;
    if (val && navigator.clipboard) {
      navigator.clipboard.writeText(val);
      toast('Copied to clipboard!');
    }
  };

  /* ---------------- 8. Report Cyber Crime & Tracking ---------------- */
  window.submitCybercrimeReport = function (ev) {
    ev.preventDefault();
    const category = document.getElementById('rep-category').value;
    const channel = document.getElementById('rep-channel').value;
    const suspect = document.getElementById('rep-suspect').value;
    const loss = document.getElementById('rep-loss').value;
    const content = document.getElementById('rep-content').value;

    const auto = AegisEngine.analyzeContent(content, channel, 'hybrid');
    const id = 'CYB-2026-' + Math.floor(1005 + Math.random() * 8900);
    state.reports.unshift({
      id,
      createdAt: new Date().toISOString().slice(0, 16).replace('T', ' '),
      category,
      channel,
      suspect: suspect || 'N/A',
      loss: loss || '₹0',
      content,
      automatedScore: auto.score,
      automatedVerdict: auto.automatedVerdict,
      indicators: auto.indicators.map((i) => i.title),
      reviewRequested: category === 'False Positive Escalation',
      manualVerdict: 'PENDING',
      reviewReason: '',
      reviewedBy: '',
      defenceZone: 'ULTRON'
    });
    state.auditLog.unshift(`${new Date().toTimeString().slice(0, 5)} • Cybercrime report ${id} submitted (${category}).`);
    saveState();
    ev.target.reset();
    toast(`Report ${id} submitted! Routing to Fraud Tracking & U.L.T.R.O.N.`);
    navigate('tracking');
  };

  function buildReportsTable(list, compact) {
    if (!list.length) return '<p class="small muted">No matching reports found.</p>';
    return `
      <table>
        <thead>
          <tr>
            <th>Case ID</th>
            <th>Category &amp; Evidence</th>
            <th>Automated Result</th>
            <th>Manual Review</th>
            <th>Defence Zone</th>
            ${compact ? '' : '<th>Actions</th>'}
          </tr>
        </thead>
        <tbody>
          ${list.map((r) => {
            const zoneBadge = r.defenceZone === 'JARVIS'
              ? '<span class="badge badge-jarvis">🟢 J.A.R.V.I.S.</span>'
              : '<span class="badge badge-ultron">🔴 U.L.T.R.O.N.</span>';
            const manBadge = r.manualVerdict === 'LEGITIMATE'
              ? '<span class="badge badge-jarvis">Legitimate</span>'
              : r.manualVerdict === 'SUSPICIOUS'
                ? '<span class="badge badge-ultron">Suspicious</span>'
                : r.manualVerdict === 'INCONCLUSIVE'
                  ? '<span class="badge badge-inconclusive">Inconclusive</span>'
                  : '<span class="badge badge-warn">Pending</span>';

            return `
              <tr>
                <td class="mono"><strong>${escapeHtml(r.id)}</strong><div class="small muted">${escapeHtml(r.createdAt)}</div></td>
                <td>
                  <strong>${escapeHtml(r.category)}</strong> <span class="small muted">(${escapeHtml(r.channel)})</span>
                  <div class="small muted" style="max-width:340px;">${escapeHtml(r.content)}</div>
                  ${r.reviewReason ? `<div class="small" style="color:var(--accent-cyan);">Reason: ${escapeHtml(r.reviewReason)}</div>` : ''}
                </td>
                <td><span class="badge badge-warn">${escapeHtml(r.automatedVerdict)} (${r.automatedScore})</span></td>
                <td>${manBadge}</td>
                <td>${zoneBadge}</td>
                ${compact ? '' : `
                  <td>
                    <div class="flex-row">
                      <button class="btn btn-sm btn-primary" onclick="openReviewModal('${r.id}')">⚖️ Review</button>
                      ${!r.reviewRequested ? `<button class="btn btn-sm" onclick="requestReportReview('${r.id}')">🙋 Request Review</button>` : '<span class="small muted">Requested</span>'}
                    </div>
                  </td>
                `}
              </tr>
            `;
          }).join('')}
        </tbody>
      </table>
    `;
  }

  window.renderTracking = function () {
    const filter = document.getElementById('tracking-filter')?.value || 'ALL';
    const q = (document.getElementById('tracking-search')?.value || '').toLowerCase();

    const filtered = state.reports.filter((r) => {
      const matchSearch = !q || r.id.toLowerCase().includes(q) || r.content.toLowerCase().includes(q) || r.category.toLowerCase().includes(q);
      if (!matchSearch) return false;
      if (filter === 'PENDING_REVIEW') return r.reviewRequested && r.manualVerdict === 'PENDING';
      if (filter === 'ALL') return true;
      return r.manualVerdict === filter;
    });

    document.getElementById('tracking-table-wrap').innerHTML = buildReportsTable(filtered, false);
  };

  window.requestReportReview = function (id) {
    const r = state.reports.find((x) => x.id === id);
    if (!r) return;
    r.reviewRequested = true;
    state.auditLog.unshift(`${new Date().toTimeString().slice(0, 5)} • User requested human review for ${id}.`);
    saveState();
    toast(`Review requested for ${id}. A reviewer can now classify it.`);
    renderTracking();
    renderDefenceBoard();
  };

  window.openReviewModal = function (id) {
    const r = state.reports.find((x) => x.id === id);
    if (!r) return;
    document.getElementById('rev-report-id').value = r.id;
    document.getElementById('rev-verdict').value = r.manualVerdict !== 'PENDING' ? r.manualVerdict : 'LEGITIMATE';
    document.getElementById('rev-reason').value = r.reviewReason || '';
    document.getElementById('review-modal-summary').innerHTML = `
      <strong class="mono">${escapeHtml(r.id)}</strong> • <span class="badge badge-warn">Automated: ${escapeHtml(r.automatedVerdict)} (${r.automatedScore}/100)</span>
      <p class="small mt-1 mb-0">${escapeHtml(r.content)}</p>
    `;
    document.getElementById('review-modal').classList.add('open');
  };

  window.submitManualReview = function (ev) {
    ev.preventDefault();
    const id = document.getElementById('rev-report-id').value;
    const verdict = document.getElementById('rev-verdict').value;
    const reason = document.getElementById('rev-reason').value.trim();

    const r = state.reports.find((x) => x.id === id);
    if (!r) return;

    r.manualVerdict = verdict;
    r.reviewReason = reason;
    r.reviewedBy = `${state.currentUser.name} (${state.currentUser.role})`;
    r.defenceZone = verdict === 'LEGITIMATE' ? 'JARVIS' : 'ULTRON';

    state.auditLog.unshift(`${new Date().toTimeString().slice(0, 5)} • ${id} classified ${verdict} → ${r.defenceZone} (Automated ${r.automatedScore}/100 preserved).`);
    saveState();
    closeModal('review-modal');
    toast(`${id} classified as ${verdict} and routed to ${r.defenceZone}!`);
    renderDefenceBoard();
    renderTracking();
    renderAdmin();
  };

  /* ---------------- 9. Cyber Volunteer ---------------- */
  function renderVolunteers() {
    document.getElementById('volunteer-missions').innerHTML = `
      <div class="defence-item">
        <strong>Mission #1: False-Positive Triage Sprint</strong>
        <p class="small muted mb-1">Review 5 citizen-flagged institutional alerts to distinguish real scams from authentic notices.</p>
        <button class="btn btn-sm btn-primary" onclick="navigate('defence')">Launch Triage →</button>
      </div>
      <div class="defence-item">
        <strong>Active Volunteers (${state.volunteers.length})</strong>
        ${state.volunteers.map((v) => `<div class="small mt-1">🏅 <strong>${escapeHtml(v.name)}</strong> — ${escapeHtml(v.skill)} (${escapeHtml(v.region)}) • <span class="mono">${v.points} pts</span></div>`).join('')}
      </div>
    `;
  }

  window.registerVolunteer = function (ev) {
    ev.preventDefault();
    const name = document.getElementById('vol-name').value.trim();
    const skill = document.getElementById('vol-skill').value;
    const region = document.getElementById('vol-region').value.trim();
    state.volunteers.unshift({ name, skill, region, points: 100 });
    saveState();
    ev.target.reset();
    toast(`Welcome to the Cyber Volunteer Grid, ${name}! (+100 pts)`);
    renderVolunteers();
  };

  /* ---------------- 10. Learning Center (Examples, Quiz Progress & Score History) ---------------- */
  function renderLearning() {
    const answeredCount = Object.keys(state.quizAnswers).length;
    const bestScore = state.quizHistory.reduce((m, h) => Math.max(m, h.percent), 0);

    document.getElementById('learning-progress-cards').innerHTML = `
      <div class="card kpi-card"><span class="kpi-label">Current Quiz Progress</span><span class="kpi-value">${answeredCount} / ${QUIZ_QUESTIONS.length}</span><div class="progress-track mt-1"><div class="progress-fill" style="width:${(answeredCount / QUIZ_QUESTIONS.length) * 100}%;"></div></div></div>
      <div class="card kpi-card"><span class="kpi-label">Best Awareness Score</span><span class="kpi-value" style="color:#34d399;">${bestScore}%</span><span class="small muted">Highest recorded attempt</span></div>
      <div class="card kpi-card"><span class="kpi-label">Attempts Logged</span><span class="kpi-value">${state.quizHistory.length}</span><span class="small muted">Persistent score history</span></div>
    `;

    document.getElementById('learning-examples').innerHTML = LEARNING_EXAMPLES.map((ex) => `
      <div class="defence-item">
        <strong>${escapeHtml(ex.title)}</strong>
        <div class="small mono mt-1" style="opacity:0.9;">"${escapeHtml(ex.sample)}"</div>
        <div class="flex-row mt-1">
          <span class="badge badge-warn">Auto: ${escapeHtml(ex.automated)}</span>
          <span class="badge badge-info">Truth: ${escapeHtml(ex.actual)}</span>
        </div>
        <div class="small muted mt-1">${escapeHtml(ex.why)}</div>
      </div>
    `).join('');

    document.getElementById('quiz-progress-badge').textContent = `${answeredCount} / ${QUIZ_QUESTIONS.length} Answered`;
    document.getElementById('learning-quiz-box').innerHTML = QUIZ_QUESTIONS.map((q, qi) => {
      const chosen = state.quizAnswers[q.id];
      return `
        <div class="defence-item">
          <strong>${qi + 1}. ${escapeHtml(q.prompt)}</strong>
          <div class="mt-1" style="display:flex; flex-direction:column; gap:6px;">
            ${q.options.map((opt, oi) => `
              <label class="flex-row" style="cursor:pointer; margin:0; font-weight:500;">
                <input type="radio" name="${q.id}" value="${oi}" ${chosen === oi ? 'checked' : ''} onchange="selectQuizAnswer('${q.id}', ${oi})" style="width:auto;" />
                <span>${escapeHtml(opt)}</span>
              </label>
            `).join('')}
          </div>
          ${chosen !== undefined ? `<div class="small mt-1" style="color:${chosen === q.answer ? '#34d399' : '#f87171'};">${chosen === q.answer ? '✅ Correct!' : '❌ Incorrect.'} ${escapeHtml(q.explain)}</div>` : ''}
        </div>
      `;
    }).join('') + `
      <div class="flex-row">
        <button class="btn btn-primary" onclick="submitQuizAttempt()">🏆 Submit &amp; Record Quiz Score</button>
        <button class="btn" onclick="resetQuiz()">Reset Quiz</button>
      </div>
    `;

    document.getElementById('quiz-history-wrap').innerHTML = `
      <table>
        <thead><tr><th>Date &amp; Time</th><th>Score</th><th>Percentage</th><th>Earned Badge</th></tr></thead>
        <tbody>
          ${state.quizHistory.map((h) => `
            <tr>
              <td class="mono">${escapeHtml(h.date)}</td>
              <td>${h.score} / ${h.total}</td>
              <td><strong>${h.percent}%</strong></td>
              <td><span class="badge badge-safe">${escapeHtml(h.badge)}</span></td>
            </tr>
          `).join('')}
        </tbody>
      </table>
    `;
  }

  window.selectQuizAnswer = function (qid, idx) {
    state.quizAnswers[qid] = idx;
    saveState();
    renderLearning();
  };

  window.submitQuizAttempt = function () {
    let correct = 0;
    QUIZ_QUESTIONS.forEach((q) => {
      if (state.quizAnswers[q.id] === q.answer) correct++;
    });
    const pct = Math.round((correct / QUIZ_QUESTIONS.length) * 100);
    const badge = pct >= 80 ? 'J.A.R.V.I.S. Sentinel' : pct >= 60 ? 'Cyber Defender' : 'Apprentice Analyst';
    state.quizHistory.unshift({
      date: new Date().toISOString().slice(0, 16).replace('T', ' '),
      score: correct,
      total: QUIZ_QUESTIONS.length,
      percent: pct,
      badge
    });
    saveState();
    toast(`Quiz recorded: ${correct}/${QUIZ_QUESTIONS.length} (${pct}%) — Badge: ${badge}`);
    renderLearning();
  };

  window.resetQuiz = function () {
    state.quizAnswers = {};
    saveState();
    renderLearning();
  };

  /* ---------------- 11. Login / Sign-In + 2FA ---------------- */
  function renderLoginView() {
    const authCard = document.getElementById('login-auth-card');
    if (state.pending2FAUser) {
      authCard.innerHTML = `
        <div class="card-header"><h2 class="card-title">🔐 Step 2: Two-Factor Authentication (2FA)</h2><span class="badge badge-warn">OTP Required</span></div>
        <p class="small muted">Enter the 6-digit TOTP code for <strong>${escapeHtml(state.pending2FAUser.email)}</strong>. (Demo authenticator code: <code class="mono">${state.activeTotp}</code>)</p>
        <form onsubmit="verify2FA(event)">
          <label for="totp-input">6-Digit 2FA Code</label>
          <input id="totp-input" type="text" maxlength="6" required value="${state.activeTotp}" class="mono" />
          <div class="flex-row mt-2">
            <button type="submit" class="btn btn-jarvis">✅ Verify &amp; Sign In</button>
            <button type="button" class="btn" onclick="cancel2FA()">Back</button>
          </div>
        </form>
      `;
    } else {
      authCard.innerHTML = `
        <div class="card-header"><h2 class="card-title">👤 Sign In / Quick Demo Access</h2><span class="badge badge-safe">2FA Protected</span></div>
        <form onsubmit="startLogin(event)">
          <label for="login-name">Display Name</label>
          <input id="login-name" type="text" required placeholder="e.g., Maya Verma" />
          <label for="login-email" class="mt-1">Email</label>
          <input id="login-email" type="email" required placeholder="user@aegis.local" />
          <label for="login-role" class="mt-1">Role</label>
          <select id="login-role">
            <option value="Citizen">Citizen</option>
            <option value="Reviewer">Reviewer (Phase 2 Classifier)</option>
            <option value="Admin">Admin</option>
          </select>
          <button type="submit" class="btn btn-primary mt-2">Continue to 2FA Verification →</button>
        </form>
        <div class="mt-2">
          <div class="small muted mb-1">1-Click Role Switch (for evaluators):</div>
          <div class="flex-row">
            <button class="btn btn-sm" onclick="quickLogin('Citizen')">Citizen Demo</button>
            <button class="btn btn-sm btn-jarvis" onclick="quickLogin('Reviewer')">Reviewer Demo</button>
            <button class="btn btn-sm btn-warn" onclick="quickLogin('Admin')">Admin Demo</button>
          </div>
        </div>
      `;
    }

    const u = state.currentUser;
    document.getElementById('twofa-setup-card').innerHTML = `
      <div class="card-header"><h2 class="card-title">🛡️ 2FA Security Vault Status</h2><span class="badge ${u.twoFA ? 'badge-safe' : 'badge-warn'}">${u.twoFA ? '2FA Enabled' : '2FA Disabled'}</span></div>
      <p class="small muted">Active Account: <strong>${escapeHtml(u.name)}</strong> (${escapeHtml(u.role)})</p>
      <div class="defence-item small mono">
        TOTP Secret: JBSWY3DPEHPK3PXP<br />
        Current Token: ${state.activeTotp}
      </div>
      <button class="btn btn-sm" onclick="toggleCurrentUser2FA()">${u.twoFA ? 'Disable 2FA' : 'Enable 2FA'}</button>
    `;
  }

  window.startLogin = function (ev) {
    ev.preventDefault();
    state.activeTotp = String(Math.floor(100000 + Math.random() * 899999));
    state.pending2FAUser = {
      id: 'U-' + Math.floor(200 + Math.random() * 700),
      name: document.getElementById('login-name').value.trim(),
      email: document.getElementById('login-email').value.trim(),
      role: document.getElementById('login-role').value,
      twoFA: true
    };
    saveState();
    renderLoginView();
  };

  window.verify2FA = function (ev) {
    ev.preventDefault();
    const code = document.getElementById('totp-input').value.trim();
    if (code !== state.activeTotp) {
      toast('Invalid 2FA code. Use the displayed authenticator token.');
      return;
    }
    state.currentUser = { ...state.pending2FAUser, verified2FA: true };
    if (!state.users.some((x) => x.email === state.currentUser.email)) {
      state.users.push({ ...state.currentUser, status: 'Active' });
    }
    state.pending2FAUser = null;
    state.auditLog.unshift(`${new Date().toTimeString().slice(0, 5)} • ${state.currentUser.name} signed in with 2FA (${state.currentUser.role}).`);
    saveState();
    toast(`Signed in with 2FA as ${state.currentUser.name} (${state.currentUser.role})!`);
    updateSessionPill();
    renderLoginView();
  };

  window.cancel2FA = function () {
    state.pending2FAUser = null;
    saveState();
    renderLoginView();
  };

  window.quickLogin = function (role) {
    const map = {
      Citizen: { id: 'U-101', name: 'Aarav Sharma', email: 'aarav@aegis.local', role: 'Citizen', twoFA: true, verified2FA: true },
      Reviewer: { id: 'U-102', name: 'Maya Verma', email: 'maya.reviewer@aegis.local', role: 'Reviewer', twoFA: true, verified2FA: true },
      Admin: { id: 'U-103', name: 'Cmdr. Vikram', email: 'admin@aegis.local', role: 'Admin', twoFA: true, verified2FA: true }
    };
    state.currentUser = map[role];
    state.pending2FAUser = null;
    saveState();
    updateSessionPill();
    renderLoginView();
    toast(`Switched session to ${state.currentUser.name} (${role})`);
  };

  window.toggleCurrentUser2FA = function () {
    state.currentUser.twoFA = !state.currentUser.twoFA;
    saveState();
    updateSessionPill();
    renderLoginView();
  };

  /* ---------------- 12. Admin Control Panel ---------------- */
  function renderAdmin() {
    document.getElementById('admin-users-wrap').innerHTML = `
      <table>
        <thead><tr><th>User</th><th>Role</th><th>2FA</th><th>Status</th><th>Action</th></tr></thead>
        <tbody>
          ${state.users.map((u, idx) => `
            <tr>
              <td><strong>${escapeHtml(u.name)}</strong><div class="small muted">${escapeHtml(u.email)}</div></td>
              <td>${escapeHtml(u.role)}</td>
              <td>${u.twoFA ? '✅ On' : '⚠️ Off'}</td>
              <td><span class="badge ${u.status === 'Active' ? 'badge-safe' : 'badge-high'}">${escapeHtml(u.status)}</span></td>
              <td><button class="btn btn-sm" onclick="toggleUserStatus(${idx})">${u.status === 'Active' ? 'Suspend' : 'Activate'}</button></td>
            </tr>
          `).join('')}
        </tbody>
      </table>
    `;

    document.getElementById('admin-audit-log').innerHTML = state.auditLog.slice(0, 8)
      .map((line) => `<div class="defence-item small mono">${escapeHtml(line)}</div>`).join('');

    document.getElementById('admin-complaints-wrap').innerHTML = buildReportsTable(state.reports, false);
  }

  window.toggleUserStatus = function (idx) {
    const u = state.users[idx];
    if (!u) return;
    u.status = u.status === 'Active' ? 'Suspended' : 'Active';
    state.auditLog.unshift(`${new Date().toTimeString().slice(0, 5)} • Admin set ${u.email} status → ${u.status}.`);
    saveState();
    renderAdmin();
  };

  /* ---------------- 13. Help & Feedback ---------------- */
  function renderFeedbacks() {
    document.getElementById('feedback-list').innerHTML = state.feedbacks.slice(0, 4)
      .map((f) => `<div class="defence-item small"><strong>${escapeHtml(f.name)}</strong> (${'⭐'.repeat(f.rating)}) — ${escapeHtml(f.message)}</div>`).join('');
  }

  window.submitFeedback = function (ev) {
    ev.preventDefault();
    state.feedbacks.unshift({
      name: document.getElementById('fb-name').value.trim(),
      rating: Number(document.getElementById('fb-rating').value),
      message: document.getElementById('fb-msg').value.trim(),
      date: new Date().toISOString().slice(0, 10)
    });
    saveState();
    ev.target.reset();
    toast('Thank you! Feedback saved.');
    renderFeedbacks();
  };

  /* ---------------- Global Controls (Theme, Cookies, Modals, Init) ---------------- */
  window.toggleTheme = function () {
    document.body.classList.toggle('theme-light');
    localStorage.setItem('aegis_theme', document.body.classList.contains('theme-light') ? 'light' : 'dark');
  };

  window.toggleSidebar = function () {
    document.getElementById('portal-sidebar').classList.toggle('open');
  };

  window.openSosModal = function () { document.getElementById('sos-modal').classList.add('open'); };
  window.closeModal = function (id) { document.getElementById(id).classList.remove('open'); };

  window.savePortalCookies = function (level) {
    localStorage.setItem('aegis_cookies', JSON.stringify({ level, savedAt: new Date().toISOString() }));
    document.getElementById('cookie-banner').classList.add('hidden');
  };

  async function detectBackendMode() {
    const pill = document.getElementById('backend-mode-pill');
    try {
      const res = await fetch('/api/health');
      if (res.ok) {
        const data = await res.json();
        pill.textContent = `🟢 ${data.runtime || 'Backend Live'}`;
        pill.className = 'badge badge-safe';
        return;
      }
    } catch (_) {}
    pill.textContent = '⚡ GitHub / Browser Mode';
  }

  document.addEventListener('DOMContentLoaded', () => {
    AegisBG3D.init();

    const savedTheme = localStorage.getItem('aegis_theme') || 'dark';
    if (savedTheme === 'light') document.body.classList.add('theme-light');

    AegisI18n.applyLanguage(AegisI18n.getLang());
    document.getElementById('lang-select-portal').addEventListener('change', (e) => {
      AegisI18n.applyLanguage(e.target.value);
    });

    if (!localStorage.getItem('aegis_cookies')) {
      document.getElementById('cookie-banner').classList.remove('hidden');
    }

    detectBackendMode();

    const initialView = (window.location.hash || '#dashboard').replace('#', '') || 'dashboard';
    navigate(initialView);
  });
})();
