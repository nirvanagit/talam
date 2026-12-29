// talam fleet console (ADR-0012).
//
// Safety rule: everything shown here comes from clusters, MCP tools, LLMs or
// people, so none of it is trusted. The page is built only with h(), which
// sets text through textContent and never parses strings as HTML (a test in
// ui_test.go fails the build if any HTML-parsing API appears in this file). The server also sends a Content-Security-Policy that
// forbids inline script, so injected markup couldn't run even if it got in.
'use strict';

const $ = (sel) => document.querySelector(sel);
const fmtTime = (s) => (s ? new Date(s).toLocaleString() : '');

// h builds an element. attrs: plain properties, except `class`, `data-*` and
// `on*` handlers. Children: strings (inserted as text), nodes, arrays, or
// null/false (skipped).
function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k.startsWith('data-')) el.setAttribute(k, String(v));
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else el[k] = v;
  }
  const add = (c) => {
    if (c === null || c === undefined || c === false) return;
    if (Array.isArray(c)) c.forEach(add);
    else if (c instanceof Node) el.appendChild(c);
    else el.appendChild(document.createTextNode(String(c)));
  };
  children.forEach(add);
  return el;
}

const badge = (cls, text) => h('span', { class: 'badge ' + cls }, text ?? cls);
const ref = (r) => (r ? `${r.kind}/${r.namespace ? r.namespace + '/' : ''}${r.name}` : '');
const json = (v) => h('pre', null, JSON.stringify(v, null, 2));
const fill = (sel, nodes) => $(sel).replaceChildren(...[].concat(nodes).filter((n) => n instanceof Node));
const empty = (text) => h('div', { class: 'empty' }, text);

async function j(url, opts) {
  const r = await fetch(url, opts);
  if (r.status === 401 && url !== '/v1/session') showLogin();
  if (!r.ok) throw new Error(`${r.status} ${await r.text()}`);
  return r.status === 204 || r.headers.get('content-length') === '0' ? null : r.json();
}

// Who is signed in: {name, roles, clusters}, or null.
let me = null;
let selectedIncident = null;
let activeTab = 'incidents';
// Last-rendered keys: views whose data hasn't changed aren't rebuilt, so an
// expanded <details> stays open across the 5-second refresh.
const rendered = {};
function changed(view, data) {
  const key = JSON.stringify(data);
  if (rendered[view] === key) return false;
  rendered[view] = key;
  return true;
}

// --- Incidents and their investigation trace -------------------------------

function latestFinding(inc) {
  return inc.findings && inc.findings.length ? inc.findings[inc.findings.length - 1] : null;
}

function renderIncidents(incidents) {
  if (!incidents.length) return fill('#incidents', empty('No incidents. Mesh is clean.'));
  fill('#incidents', incidents.map((inc) => {
    const f = latestFinding(inc);
    return h('div', {
      class: 'row clickable' + (inc.id === selectedIncident ? ' selected' : ''),
      onclick: () => { selectedIncident = inc.id; refresh(); },
    },
      h('div', { class: 'top' },
        badge(f ? f.severity : 'Info'),
        badge(inc.state),
        inc.complete && badge('Applied', 'Complete'),
        f && f.analyzerId.startsWith('policy/') && badge('kind', 'policy'),
        h('span', { class: 'spacer' }),
        h('span', { class: 'muted' }, fmtTime(inc.lastSeen))),
      f && h('div', { class: 'res' }, `${f.cluster} · ${ref(f.resource)} · ${f.analyzerId}`),
      h('div', { class: 'exp' },
        inc.explanation ? inc.explanation
          : inc.explainError ? h('span', { class: 'err' }, 'explain failed: ' + inc.explainError)
            : h('span', { class: 'muted' }, 'explaining…')));
  }));
}

const traceLabels = {
  'incident.opened': 'Agent reported',
  'incident.reopened': 'Agent reported again',
  'incident.resolved': 'Agent no longer reports',
  'mcp.call': 'Tool call in the cluster',
  'mcp.request': 'LLM asked for a tool call',
  'llm.plan': 'LLM: look further?',
  'llm.explain': 'LLM: explain',
  'llm.propose': 'LLM: propose fix',
  'proposal.created': 'Proposal created',
  'proposal.decided': 'Decision',
  'proposal.claimed': 'Claimed for applying',
  'proposal.claim_expired': 'Claim expired',
  'proposal.outcome': 'Outcome reported',
};

function traceDetail(ev) {
  const d = ev.detail || {};
  switch (ev.kind) {
    case 'mcp.call':
      return [
        h('details', null, h('summary', null, 'arguments'), json(d.arguments)),
        h('details', null, h('summary', null, `result (${d.resultBytes || 0} bytes)`), h('pre', null, d.result || '')),
      ];
    case 'mcp.request':
      return [
        d.why ? h('div', { class: 'muted' }, d.why) : null,
        h('details', null, h('summary', null, 'arguments'), json(d.arguments)),
      ];
    case 'llm.plan':
    case 'llm.explain':
    case 'llm.propose':
      return [
        h('details', null, h('summary', null, 'system prompt'), h('pre', null, d.system || '')),
        h('details', null, h('summary', null, 'evidence sent'), h('pre', null, d.prompt || '')),
        h('details', { open: true }, h('summary', null, 'model response'), h('pre', null, d.response || '(none)')),
      ];
    default:
      return Object.keys(d).length ? h('details', null, h('summary', null, 'details'), json(d)) : null;
  }
}

async function renderIncidentDetail() {
  if (!selectedIncident) return fill('#incident-detail', empty('Select an incident to see what the agent reported, which MCP tools were called, and what the LLM was asked and answered.'));
  const at = signedInSince;
  let inc, trace;
  try {
    [inc, trace] = await Promise.all([
      j(`/v1/incidents/${encodeURIComponent(selectedIncident)}`),
      j(`/v1/incidents/${encodeURIComponent(selectedIncident)}/trace`),
    ]);
  } catch (e) {
    if (at !== signedInSince) return;
    return fill('#incident-detail', h('div', { class: 'err' }, String(e)));
  }
  if (at !== signedInSince || !changed('detail', [inc, trace])) return;
  const f = latestFinding(inc);
  fill('#incident-detail', [
    h('div', { class: 'top' }, badge(inc.state), h('span', { class: 'res' }, inc.id)),
    f && h('div', { class: 'res' }, `${f.cluster} · ${ref(f.resource)} · ${f.analyzerId}`),
    h('details', null, h('summary', null, `latest finding evidence`), json(f ? f.rawEvidence : {})),
    h('h2', { class: 'mt' }, 'Trace'),
    trace.length ? h('div', { class: 'timeline' }, trace.map((ev) =>
      h('div', { class: 'event' + (ev.error ? ' failed' : '') },
        h('div', { class: 'top' },
          h('strong', null, traceLabels[ev.kind] || ev.kind),
          h('span', { class: 'res' }, ev.actor),
          ev.durationMs ? h('span', { class: 'muted' }, `${ev.durationMs} ms`) : null,
          h('span', { class: 'spacer' }),
          h('span', { class: 'muted' }, fmtTime(ev.at))),
        h('div', null, ev.summary),
        ev.error && h('div', { class: 'err' }, ev.error),
        traceDetail(ev)))) : empty('No trace recorded for this incident.'),
  ]);
}

// --- Proposals --------------------------------------------------------------

function renderProposals(proposals) {
  if (!proposals.length) return fill('#proposals', empty('No proposals yet.'));
  fill('#proposals', proposals.map((p) => h('div', { class: 'row' },
    h('div', { class: 'top' },
      badge(p.state),
      p.unapprovedApply && badge('unapproved', 'applied without approval'),
      h('span', { class: 'muted' }, `risk: ${p.riskTier} · ${p.cluster} · ${fmtTime(p.createdAt)}`)),
    h('div', { class: 'res' }, ref(p.target)),
    h('div', { class: 'exp' }, p.summary),
    json(p.patch),
    p.state === 'Pending' && me && me.roles.includes('approver')
      ? h('div', { class: 'actions' },
        h('button', { onclick: () => decide(p.id, true) }, 'Approve'),
        h('button', { class: 'reject', onclick: () => decide(p.id, false) }, 'Reject'))
      : h('div', { class: 'muted mt-s' },
        [p.decidedBy && `decided by ${p.decidedBy}`,
          p.claimedBy && `claimed by ${p.claimedBy} until ${fmtTime(p.claimExpires)}`, p.appliedBy && `applied by ${p.appliedBy}`,
          p.outcome, p.rejectReason && `rejected: ${p.rejectReason}`].filter(Boolean).join(' · ')))));
}

async function decide(id, approve) {
  // The server records the signed-in principal as the decider.
  if (approve && !window.confirm(`Approve ${id} as ${me.name}?`)) return;
  const reason = approve ? '' : window.prompt(`Reject ${id} as ${me.name}. Reason (optional):`, '');
  if (reason === null) return;
  try {
    await j(`/v1/proposals/${encodeURIComponent(id)}/decision`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ approve, reason }),
    });
  } catch (e) {
    window.alert(String(e));
  }
  refresh();
}

// --- Compliance -------------------------------------------------------------

function renderCompliance(statuses) {
  if (!statuses.length) {
    return fill('#compliance', empty('No compliance reports yet. Agents send one after their first scan once policies exist.'));
  }
  fill('#compliance', statuses.map((st) => {
    const rep = st.report;
    const failing = (rep.results || []).filter((r) => r.status === 'NonCompliant' || r.status === 'Error');
    const exempt = (rep.results || []).filter((r) => r.status === 'Exempt');
    return h('div', { class: 'row' },
      h('div', { class: 'top' },
        h('strong', null, st.cluster),
        st.stale && badge('stale', 'stale policy set'),
        h('span', { class: 'spacer' }),
        h('span', { class: 'muted' }, 'evaluated ' + fmtTime(rep.evaluatedAt))),
      h('table', null,
        h('tr', null, ['Policy', 'Status', 'Severity', 'Compliant', 'Non-compliant', 'Exempt', 'Errors'].map((c) => h('th', null, c))),
        (rep.summaries || []).map((s) => h('tr', null,
          h('td', null, s.policy), h('td', null, badge(s.status)), h('td', null, s.severity),
          h('td', null, s.compliant), h('td', null, s.nonCompliant), h('td', null, s.exempt), h('td', null, s.errors)))),
      failing.length > 0 && h('details', { open: failing.length <= 10 },
        h('summary', null, `${failing.length} non-compliant or failed result(s)`),
        h('table', null,
          h('tr', null, ['Policy', 'Target', 'Status', 'Why'].map((c) => h('th', null, c))),
          failing.map((r) => h('tr', null,
            h('td', null, r.policy), h('td', { class: 'res' }, ref(r.target)),
            h('td', null, badge(r.status)), h('td', null, r.message))))),
      exempt.length > 0 && h('details', null,
        h('summary', null, `${exempt.length} exempt result(s)`),
        h('table', null,
          h('tr', null, ['Policy', 'Target', 'Reason', 'Approved by', 'Expires'].map((c) => h('th', null, c))),
          exempt.map((r) => h('tr', null,
            h('td', null, r.policy), h('td', { class: 'res' }, ref(r.target)),
            h('td', null, r.exemption.reason), h('td', null, r.exemption.approvedBy),
            h('td', null, fmtTime(r.exemption.expires)))))));
  }));
}

function renderPolicies(list) {
  const rows = (list.policies || []).map((p) => h('tr', null,
    h('td', null, p.name, p.title ? h('div', { class: 'muted' }, p.title) : null),
    h('td', { class: 'res' }, p.check.id),
    h('td', null, badge(p.severity)),
    h('td', null, p.clusters && p.clusters.names && p.clusters.names.length ? p.clusters.names.join(', ') : 'all'),
    h('td', null, p.raiseIncident ? 'yes' : 'no'),
    h('td', null, String((p.exemptions || []).length))));
  const invalid = Object.entries(list.invalid || {});
  fill('#policies', [
    !list.loaded && h('div', { class: 'err' }, 'talam-server has not read its TalamPolicy objects yet (check its logs and RBAC). Agents get no policy set and compliance reports change no incidents until it does.'),
    rows.length
      ? h('table', null, h('tr', null, ['Policy', 'Check', 'Severity', 'Clusters', 'Raises incidents', 'Exemptions'].map((c) => h('th', null, c))), rows)
      : empty('No TalamPolicy objects. Apply deploy/policies/baseline.yaml on the server cluster to start.'),
    invalid.length > 0 && h('div', { class: 'mt' },
      h('div', { class: 'err' }, `${invalid.length} TalamPolicy object(s) rejected and not sent to any agent:`),
      invalid.map(([name, why]) => h('div', { class: 'res' }, `${name}: ${why}`))),
  ]);
}

// --- Refresh loop -----------------------------------------------------------

// Changes at every sign-in and sign-out. An answer that was asked for by the
// previous user must not be shown to the next one.
let signedInSince = 0;

async function refresh() {
  if (!me) return;
  const at = signedInSince;
  try {
    const [stats, incidents, proposals, compliance, policies] = await Promise.all([
      j('/v1/stats'), j('/v1/incidents'), j('/v1/proposals'), j('/v1/compliance'), j('/v1/policies'),
    ]);
    if (at !== signedInSince) return;
    $('#provider').textContent = 'LLM: ' + (stats.llmProvider || 'unresolved');
    const nonCompliant = compliance.reduce((n, c) => n + (c.report.summaries || []).filter((s) => s.status === 'NonCompliant').length, 0);
    fill('#stats', [
      ['Open incidents', stats.openIncidents],
      ['Resolved', stats.resolvedIncidents],
      ['Pending proposals', stats.pendingProposals],
      ['Applied fixes', stats.appliedProposals],
      ['Clusters', (stats.clusters || []).length],
      ['Failing policies', nonCompliant],
    ].map(([l, n]) => h('div', { class: 'stat' }, h('div', { class: 'n' }, n ?? 0), h('div', { class: 'l' }, l))));
    if (changed('incidents', [incidents, selectedIncident])) renderIncidents(incidents);
    if (changed('proposals', proposals)) renderProposals(proposals);
    if (changed('compliance', compliance)) renderCompliance(compliance);
    if (changed('policies', policies)) renderPolicies(policies);
    await renderIncidentDetail();
  } catch (e) {
    if (at !== signedInSince) return;
    fill('#stats', h('div', { class: 'err' }, 'Refresh failed: ' + e));
  }
}

function showTab(tab) {
  activeTab = tab;
  document.querySelectorAll('#tabs button').forEach((b) => b.classList.toggle('active', b.dataset.tab === tab));
  document.querySelectorAll('.view').forEach((v) => { v.hidden = v.id !== 'view-' + tab; });
}

// --- Signing in -------------------------------------------------------------

function showLogin() {
  me = null;
  signedInSince++;
  selectedIncident = null;
  for (const k of Object.keys(rendered)) delete rendered[k];
  // Leave no cluster data on a signed-out page.
  ['#stats', '#incidents', '#incident-detail', '#proposals', '#compliance', '#policies'].forEach((s) => fill(s, []));
  $('#app').hidden = true;
  $('#user').hidden = true;
  $('#login').hidden = false;
}

function showApp(principal) {
  me = principal;
  signedInSince++;
  $('#user-name').textContent = me.name;
  $('#login').hidden = true;
  $('#app').hidden = false;
  $('#user').hidden = false;
  refresh();
}

async function signIn() {
  const token = $('#token').value.trim();
  $('#token').value = '';
  $('#login-error').textContent = '';
  if (!token) return;
  try {
    showApp(await j('/v1/session', {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ token }),
    }));
  } catch (e) {
    $('#login-error').textContent = 'Sign-in failed: ' + e.message;
  }
}

async function signOut() {
  try { await j('/v1/session', { method: 'DELETE' }); } catch (e) { window.alert(String(e)); }
  showLogin();
}

document.addEventListener('DOMContentLoaded', () => {
  $('#sign-in').addEventListener('click', signIn);
  $('#token').addEventListener('keydown', (e) => { if (e.key === 'Enter') signIn(); });
  $('#sign-out').addEventListener('click', signOut);
  document.querySelectorAll('#tabs button').forEach((b) => b.addEventListener('click', () => showTab(b.dataset.tab)));
  showTab(activeTab);
  j('/v1/whoami').then(showApp, showLogin);
  setInterval(refresh, 5000);
});
