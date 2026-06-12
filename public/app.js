const grid = document.getElementById('checks-grid');
const scoreRing = document.getElementById('score-ring');
const scoreValue = document.getElementById('score-value');
const scoreHeadline = document.getElementById('score-headline');
const scoreDetail = document.getElementById('score-detail');
const generatedAt = document.getElementById('generated-at');
const refreshBtn = document.getElementById('refresh-btn');
const auditBadge = document.getElementById('audit-badge');
const actionResult = document.getElementById('action-result');

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) =>
    ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])
  );
}

function renderCheck(check) {
  const card = document.createElement('div');
  card.className = `check-card ${check.status}`;
  const labels = { ok: 'OK', warn: 'Review', bad: 'Problem', info: 'Info', error: 'Error' };
  card.innerHTML = `
    <div class="check-head">
      <h3>${escapeHtml(check.title)}</h3>
      <span class="status-pill ${check.status}">${labels[check.status] || check.status}</span>
    </div>
    <p class="check-summary">${escapeHtml(check.summary)}</p>
    ${
      check.details && check.details.length
        ? `<details class="check-details"><summary>Details (${check.details.length})</summary>
           <ul>${check.details.map((d) => `<li>${escapeHtml(d)}</li>`).join('')}</ul></details>`
        : ''
    }`;
  return card;
}

function scoreColor(score) {
  if (score >= 85) return 'var(--ok)';
  if (score >= 60) return 'var(--warn)';
  return 'var(--bad)';
}

function renderSparkline(hist) {
  if (!hist || hist.length < 2) return '';
  const w = 220, h = 42;
  const scores = hist.map((p) => p.score);
  const min = Math.min(...scores);
  const max = Math.max(...scores);
  const span = Math.max(max - min, 1);
  const pts = hist
    .map((p, i) =>
      `${((i / (hist.length - 1)) * (w - 4) + 2).toFixed(1)},` +
      `${(h - 5 - ((p.score - min) / span) * (h - 10)).toFixed(1)}`
    )
    .join(' ');
  return `<div class="spark">
    <svg width="${w}" height="${h}" viewBox="0 0 ${w} ${h}">
      <polyline points="${pts}" fill="none" stroke="var(--accent)" stroke-width="2" stroke-linejoin="round"/>
    </svg>
    <span class="muted">Score trend — last ${hist.length} scans (${min}–${max})</span>
  </div>`;
}

function renderDiff(diff, scoreHistory) {
  const el = document.getElementById('diff-content');
  const spark = renderSparkline(scoreHistory);
  if (!diff) {
    el.innerHTML = `<p class="muted">This is the first recorded scan — a baseline has been saved. From the next scan onward, anything that appears or disappears will be listed here.</p>${spark}`;
    return;
  }
  const when = new Date(diff.previousScanAt).toLocaleString();
  if (!diff.changes.length && !diff.statusChanges.length) {
    el.innerHTML = `<p class="diff-clean">✔ Nothing changed since the previous scan (${when}).</p>${spark}`;
    return;
  }
  let html = `<p class="muted">Compared with previous scan (${when}):</p>`;
  for (const sc of diff.statusChanges) {
    html += `<p class="diff-status">${escapeHtml(sc.check)}: <strong>${sc.from} → ${sc.to}</strong></p>`;
  }
  for (const ch of diff.changes) {
    html += `<div class="diff-group"><h4>${escapeHtml(ch.check)}</h4><ul>`;
    html += ch.added.map((i) => `<li class="diff-added">＋ ${escapeHtml(i)}</li>`).join('');
    html += ch.removed.map((i) => `<li class="diff-removed">－ ${escapeHtml(i)}</li>`).join('');
    html += `</ul></div>`;
  }
  el.innerHTML = html + spark;
}

function scoreHeadlineText(score, checks) {
  const bad = checks.filter((c) => c.status === 'bad').length;
  const warn = checks.filter((c) => c.status === 'warn').length;
  if (bad > 0) return `${bad} problem(s) need attention`;
  if (warn > 0) return `Healthy overall — ${warn} item(s) worth reviewing`;
  return 'Your system looks healthy';
}

async function loadChecks() {
  refreshBtn.disabled = true;
  scoreHeadline.textContent = 'Scanning your system…';
  scoreDetail.textContent = 'Running 17 read-only checks. Nothing is changed on your computer.';
  scoreValue.textContent = '–';
  grid.innerHTML = '';
  try {
    const res = await fetch('/api/checks');
    const data = await res.json();

    auditBadge.classList.toggle('hidden', !data.auditOnly);
    document.querySelectorAll('.btn.action').forEach((b) => (b.disabled = data.auditOnly));

    scoreValue.textContent = data.score;
    scoreRing.style.setProperty('--pct', data.score);
    scoreRing.style.setProperty('--ring-color', scoreColor(data.score));
    scoreHeadline.textContent = scoreHeadlineText(data.score, data.checks);
    scoreDetail.textContent =
      'Score covers antivirus, firewall, exposure, persistence and account checks. Open each card for details.';
    generatedAt.textContent = `Last scan: ${new Date(data.generatedAt).toLocaleString()}`;

    renderDiff(data.diff, data.scoreHistory);

    const order = { bad: 0, warn: 1, error: 2, info: 3, ok: 4 };
    data.checks
      .slice()
      .sort((a, b) => order[a.status] - order[b.status])
      .forEach((c) => grid.appendChild(renderCheck(c)));
  } catch (e) {
    scoreHeadline.textContent = 'Scan failed';
    scoreDetail.textContent = `Could not reach the TotalSec server: ${e.message}`;
  } finally {
    refreshBtn.disabled = false;
  }
}

async function runAction(id, btn) {
  const labels = {
    'quick-scan': 'start a Defender quick scan',
    'full-scan': 'start a Defender FULL scan (can take over an hour)',
    'update-signatures': 'update Defender virus definitions',
  };
  if (!confirm(`This will ${labels[id]}. Continue?`)) return;
  btn.disabled = true;
  try {
    const res = await fetch('/api/action', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ id }),
    });
    const data = await res.json();
    actionResult.textContent = data.message;
    actionResult.classList.remove('hidden');
  } catch (e) {
    actionResult.textContent = `Action failed: ${e.message}`;
    actionResult.classList.remove('hidden');
  } finally {
    btn.disabled = false;
  }
}

refreshBtn.addEventListener('click', loadChecks);
document.querySelectorAll('.btn.action').forEach((btn) =>
  btn.addEventListener('click', () => runAction(btn.dataset.action, btn))
);

loadChecks();
