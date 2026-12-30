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
let llm = {}; // stats.llm: how much the LLM is used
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
        inc.explanation ? [inc.explanationPending && h('div', { class: 'muted' }, 'This explanation is about an earlier report. ' + llmWait(inc)), inc.explanation]
          : inc.explanationPending ? h('span', { class: 'muted' }, 'Not explained yet. ' + llmWait(inc))
          : inc.explainError ? h('span', { class: 'err' }, 'explain failed: ' + inc.explainError)
            : h('span', { class: 'muted' }, 'explaining…')));
  }));
}

// llmWait says why an incident hasn't been given to the LLM (ADR-0019).
function llmWait(inc) {
  if (inc.state !== 'Open') return 'The problem was gone before the LLM was asked.';
  if (llm.held) return "talam can't read the LLM's limits, so it asks nothing. The server's log says why.";
  if (llm.callsPerDay === 0) return 'LLM calls are turned off (callsPerDay is 0).';
  return llm.nextRun ? `The LLM is asked from ${fmtTime(llm.nextRun)}.` : 'The LLM is asked shortly.';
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
  'alert.matched': 'An alert names this',
  'llm.diagnose': 'LLM: does this explain an alert?',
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
    case 'llm.diagnose':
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
    h('div', { class: 'top' }, badge(inc.state), h('span', { class: 'res' }, inc.id),
      h('span', { class: 'spacer' }),
      f && h('a', { class: 'button', href: `/v1/incidents/${encodeURIComponent(inc.id)}/report?format=html`, target: '_blank', rel: 'noopener' }, 'RCA report')),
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

// --- Diagnoses of incoming alerts (ADR-0020) ---------------------------------

const diagnosisStates = {
  Checking: ['Pending', 'checking'], Likely: ['Critical', 'likely cause found'], Possible: ['Warning', 'possible causes'],
  NothingFound: ['Info', 'nothing found'], Unknown: ['Unknown', 'could not check'],
};
const matchedBy = {
  'named': 'The alert names it', 'namespace': 'Same namespace', 'mesh-wide': 'Can affect the whole mesh',
};

function renderDiagnoses(list) {
  if (!list.length) {
    return fill('#diagnoses', empty('No alerts received. Let Alertmanager or Grafana call talam when an alert fires, and talam looks for its cause in the mesh.'));
  }
  fill('#diagnoses', list.map((d) => {
    const [cls, text] = diagnosisStates[d.state] || ['Info', d.state];
    return h('div', { class: 'row' },
      h('div', { class: 'top' },
        h('strong', null, d.alert),
        badge(cls, text),
        d.resolvedAt ? badge('Resolved', 'alert over') : badge('Open', 'firing'),
        h('span', { class: 'spacer' }),
        h('span', { class: 'muted' }, `${d.cluster} · received ${fmtTime(d.receivedAt)} from ${d.from}`)),
      d.annotations && (d.annotations.summary || d.annotations.description)
        && h('div', { class: 'exp' }, d.annotations.summary || d.annotations.description),
      h('div', { class: 'exp muted' }, d.reason),
      d.answer && h('div', { class: 'exp' }, h('strong', null, 'LLM: '), d.answer),
      d.answerNote && h('div', { class: 'muted mt-s' }, d.answerNote),
      d.matches.length > 0 && h('table', { class: 'mt-s' },
        h('tr', null, ['Problem', 'Why it is listed', 'Now', 'Since'].map((t) => h('th', null, t))),
        d.matches.map((m) => h('tr', null,
          h('td', null, badge(m.severity), ' ', h('a', { href: '#incident=' + encodeURIComponent(m.incidentId) }, ref(m.resource)),
            h('div', { class: 'res' }, m.analyzerId),
            m.explanation && h('details', null, h('summary', null, 'explanation'), h('div', { class: 'exp' }, m.explanation))),
          h('td', null, matchedBy[m.how] || m.how),
          h('td', null, badge(m.state)),
          h('td', { class: 'nowrap' }, fmtTime(m.firstSeen))))),
      h('details', null, h('summary', null, 'the alert'), json({ startsAt: d.startsAt, labels: d.labels, annotations: d.annotations })));
  }));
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

// --- Security (ADR-0013) ----------------------------------------------------

const sourceNames = {
  'istio': 'Istio security bulletins', 'kubernetes': 'Kubernetes CVE feed', 'cisa-kev': 'CISA known exploited vulnerabilities',
  'first-epss': 'EPSS scores by FIRST',
};
const verdictText = { Affected: 'Vulnerable', NotListed: 'No bulletin lists it', Unknown: 'Not checked' };
const componentNames = { 'control-plane': 'Control plane', 'sidecar': 'Sidecar', 'gateway': 'Gateway', 'ztunnel': 'ztunnel' };

// Only a link the server built to istio.io is followed.
const bulletinLink = (b) => (b.url.startsWith('https://istio.io/')
  ? h('a', { href: b.url, target: '_blank', rel: 'noopener noreferrer' }, b.id) : b.id);

const kubernetesNames = { 'kubernetes': 'Kubernetes API server', 'kubelet': 'Nodes (kubelet)', 'ingress-nginx': 'ingress-nginx' };
const kubernetesVerdict = { Affected: 'Vulnerable', NotListed: 'No CVE lists it', Unknown: 'Not checked' };

// Only a link the server built to a Kubernetes issue is followed.
const cveLink = (c) => ((c.url || '').startsWith('https://github.com/kubernetes/kubernetes/issues/')
  ? h('a', { href: c.url, target: '_blank', rel: 'noopener noreferrer' }, c.id) : c.id);

// percent never rounds a chance to nothing or to certainty.
const percent = (x) => (x >= 0.99 ? 'over 99%' : x >= 0.1 ? `${Math.round(x * 100)}%` : x >= 0.001 ? `${(x * 100).toFixed(1)}%` : 'under 0.1%');

// EPSS is about attacks anywhere in the world, so the text never says "you".
// At the top, rounding would claim "more than 100% of all CVEs".
const likelihood = (l, name) => l && h('div', { class: l.percentile >= 0.95 ? 'likely' : '' },
  `${name ? l.cve + ': ' : ''}${percent(l.score)} chance of attacks in 30 days`,
  h('div', { class: 'muted' }, `more than ${Math.min(99, Math.floor(l.percentile * 100))}% of all CVEs`));

function kubernetesTable(c, byId) {
  if (!c.reported) return null;
  if (!c.kubernetes.length) {
    return h('div', { class: 'muted mt-s' }, "Kubernetes version not reported. This cluster's agent may be older than this feature.");
  }
  return [
    h('table', null,
      h('tr', null, ['Kubernetes', 'Version', 'Status', 'Why', 'First release not listed', 'Count'].map((t) => h('th', null, t))),
      c.kubernetes.map((v) => h('tr', null,
        h('td', null, kubernetesNames[v.component] || v.component),
        h('td', { class: 'res nowrap' }, v.tag || '(no version)'),
        h('td', { class: 'nowrap' }, badge(v.verdict, kubernetesVerdict[v.verdict]),
          v.knownExploited && h('div', { class: 'mt-s' }, badge('Critical', 'known exploited'))),
        h('td', null,
          v.cves.length > 0 && h('div', null, `${v.cves.length} CVE(s) list this release` + (v.worstCvss !== undefined ? `, worst CVSS ${v.worstCvss.toFixed(1)}` : '')),
          v.knownExploited && h('div', null, 'Exploited: ' + v.knownExploited.join(', ')),
          likelihood(v.likeliest, true),
          v.cves.length > 0 && h('details', null, h('summary', null, 'CVEs'),
            v.cves.map((id) => h('div', null, byId[id] ? [cveLink(byId[id]), ' ' + byId[id].summary] : id))),
          v.reason && h('div', { class: 'muted' }, v.reason)),
        h('td', null, v.upgradeTo || ''),
        h('td', { class: 'nowrap' }, v.component === 'kubelet' ? `${v.count} node(s)` : v.component === 'ingress-nginx' ? `${v.count} pod(s)` : '')))),
    !c.kubernetes.some((v) => v.component === 'kubelet')
      && h('div', { class: 'muted' }, 'Node versions not reported: the agent may lack the permission to list nodes.'),
  ];
}

function renderKubernetesCVEs(sec) {
  const row = (c) => h('tr', null,
    h('td', { class: 'nowrap' }, cveLink(c), h('div', { class: 'muted' }, c.published)),
    h('td', null, c.summary, c.knownExploited && h('div', null, badge('Critical', 'known exploited'))),
    h('td', null, c.cvss !== undefined ? c.cvss.toFixed(1) : ''),
    h('td', null, likelihood(c.likelihood)),
    h('td', null, (c.affected || []).map((r) => h('div', null, r))),
    h('td', null, (c.affectedClusters || []).join(', ')));
  const table = (list) => h('table', null,
    h('tr', null, ['CVE', 'What', 'CVSS', 'Attacks (EPSS)', 'Affected releases', 'Your clusters'].map((t) => h('th', null, t))), list.map(row));
  const check = sec.kubernetesCves.filter((c) => c.checkYourself);
  const other = sec.kubernetesCves.filter((c) => c.otherSoftware);
  const rest = sec.kubernetesCves.filter((c) => !c.checkYourself && !c.otherSoftware);
  fill('#security-kubernetes', sec.kubernetesCves.length ? [
    rest.length > 0 && table(rest),
    check.length > 0 && h('details', null,
      h('summary', null, `${check.length} CVE(s) to check yourself: talam can't tell from their text which versions are affected`), table(check)),
    other.length > 0 && h('details', null,
      h('summary', null, `${other.length} CVE(s) left out: their text names other software, such as kubectl or a storage driver`),
      other.map((c) => h('div', null, cveLink(c), ' ' + c.summary))),
    h('div', { class: 'muted mt-s' }, 'Shown: the newest CVEs in Kubernetes and ingress-nginx, those that list a version you run, and those to check yourself.'),
  ] : empty('No CVEs read yet.'));
}

function renderSecurity(sec) {
  fill('#security-sources', [
    !sec.watching && h('div', { class: 'err' }, 'The server was started with -advisories=false, so new bulletins are not read.'),
    ...sec.sources.map((s) => h('div', { class: s.error ? 'err' : 'muted' },
      `${sourceNames[s.id] || s.id}: `,
      s.readAt ? `last read ${fmtTime(s.readAt)}` : 'never read',
      s.dataDate && `, made on ${s.dataDate}`,
      s.error && `. The last try (${fmtTime(s.checkedAt)}) failed: ${s.error}`)),
  ]);

  const byId = Object.fromEntries(sec.bulletins.map((b) => [b.id, b]));
  const cveById = Object.fromEntries(sec.kubernetesCves.map((c) => [c.id, c]));
  renderKubernetesCVEs(sec);
  fill('#security-clusters', sec.clusters.length ? sec.clusters.map((c) => h('div', { class: 'row mt-s' },
    h('div', { class: 'top' },
      h('strong', null, c.cluster),
      !c.connected && badge('stale', 'agent not connected'),
      c.outOfDateSince && badge('stale', 'versions as of ' + fmtTime(c.outOfDateSince)),
      nextScan(c)),
    !c.reported
      ? h('div', { class: 'muted' }, "Not reported: this cluster's agent hasn't said which mesh versions run. It may be older than this feature.")
      : !c.versions.length
        ? h('div', { class: 'muted' }, 'The agent found no Istio control plane or proxies.')
        : h('table', null,
          h('tr', null, ['Component', 'Version', 'Status', 'Why', 'First release not listed', 'Pods'].map((t) => h('th', null, t))),
          c.versions.map((v) => h('tr', null,
            h('td', null, componentNames[v.component] || v.component),
            h('td', { class: 'res nowrap' }, v.imageTag || '(no tag)'),
            h('td', { class: 'nowrap' }, badge(v.verdict, verdictText[v.verdict]),
              v.knownExploited && h('div', { class: 'mt-s' }, badge('Critical', 'known exploited'))),
            h('td', null,
              v.bulletins.length > 0 && h('div', null,
                `${v.bulletins.length} bulletin(s)` + (v.worstCvss !== undefined ? `, worst CVSS ${v.worstCvss.toFixed(1)}` : '')),
              v.knownExploited && h('div', null, 'Exploited: ' + v.knownExploited.join(', ')),
              likelihood(v.likeliest, true),
              v.bulletins.length > 0 && h('details', null, h('summary', null, 'bulletins'),
                v.bulletins.map((id) => h('div', null, byId[id] ? [bulletinLink(byId[id]), ' ' + byId[id].description] : id))),
              v.reason && h('div', { class: 'muted' }, v.reason)),
            h('td', null, v.upgradeTo || ''),
            h('td', { class: 'nowrap' }, v.pods,
              v.workloads && h('details', null, h('summary', null, 'workloads'),
                v.workloads.map((w) => h('div', { class: 'res' }, `${w.namespace}/${w.name} (${w.pods})`))))))),
    kubernetesTable(c, cveById))) : empty('No clusters yet.'));

  const row = (b) => h('tr', null,
    h('td', { class: 'nowrap' }, bulletinLink(b), h('div', { class: 'muted' }, b.published)),
    h('td', null, b.description, b.cves && h('div', { class: 'res' }, b.cves.map((c, i) => [h('span', { class: 'nowrap' }, c + (i < b.cves.length - 1 ? ',' : '')), ' '])),
      b.knownExploited && badge('Critical', 'known exploited: ' + b.knownExploited.join(', '))),
    h('td', null, b.cvss !== undefined ? b.cvss.toFixed(1) : ''),
    h('td', null, likelihood(b.likeliest, (b.cves || []).length > 1)),
    h('td', null, b.releases.map((r) => h('div', null, r))),
    h('td', null, (b.affectedClusters || []).join(', ')));
  const table = (list) => h('table', null,
    h('tr', null, ['Bulletin', 'What', 'CVSS', 'Attacks (EPSS)', 'Affected releases', 'Your clusters'].map((t) => h('th', null, t))), list.map(row));
  const unclear = sec.bulletins.filter((b) => b.unclear);
  const rest = sec.bulletins.filter((b) => !b.unclear);
  fill('#security-bulletins', sec.bulletins.length ? [
    rest.length > 0 && table(rest),
    unclear.length > 0 && h('details', null,
      h('summary', null, `${unclear.length} bulletin(s) to check yourself: they describe some affected releases in words, so talam can't match all of them to versions`),
      table(unclear)),
    h('div', { class: 'muted mt-s' }, 'Shown: the newest bulletins, those that list a version you run, and those to check yourself.'),
  ] : empty('No bulletins read yet.'));
}

// --- Unusual traffic (ADR-0015) --------------------------------------------

const eventText = {
  'new-caller': 'New caller', 'new-outside': 'New outside address', 'plaintext': 'Unencrypted calls',
  'denied': 'Many refused calls', 'not-found': 'Many calls to missing pages',
  'known-bad': 'Known bad address',
};
const eventHelp = {
  'new-caller': 'called something in the cluster it never called before',
  'new-outside': 'called an address outside the mesh it never called before',
  'plaintext': 'sent calls without mutual TLS, which it did not do before',
  'denied': 'got many 401 or 403 answers',
  'not-found': 'got many 404 answers, as when someone looks for pages that might exist',
  'known-bad': 'called an address that ThreatFox lists as used by attackers',
};

const threatUses = {
  'botnet_cc': 'controls infected machines', 'payload_delivery': 'spreads malware', 'payload': 'malware itself', 'cc_skimming': 'steals card details',
};

function threat(t) {
  return h('div', { class: 'mt-s' },
    h('div', { class: 'res' }, t.target),
    h('div', null, [t.malware, threatUses[t.use] || t.use].filter(Boolean).join(': ')),
    h('div', { class: 'muted' }, `ThreatFox is ${t.confidence}% confident`, t.listed && `, listed since ${t.listed}`, '. ',
      t.url.startsWith('https://threatfox.abuse.ch/ioc/') && h('a', { href: t.url, target: '_blank', rel: 'noopener noreferrer' }, 'Its report')),
    t.compromised && h('div', { class: 'muted' }, 'It belongs to someone whose server was taken over, so the call may be an ordinary one.'));
}

function trafficEvent(e) {
  const name = e.sourceWorkload ? `${e.sourceNamespace}/${e.sourceWorkload}`
    : e.sourcePrincipal ? 'Caller that hid its name' : 'Unknown caller';
  return h('tr', null,
    h('td', { class: 'nowrap' }, badge(e.urgent ? 'Critical' : e.kind === 'new-caller' && !e.wide ? 'Info' : 'Warning', eventText[e.kind] || e.kind)),
    h('td', null, h('strong', null, name), ' ' + (eventHelp[e.kind] || ''),
      e.wide && h('div', null, 'It reached many new destinations, as when something is looking around.'),
      h('div', { class: 'muted' }, e.sourcePrincipal ? 'Certificate it showed, as reported by the called proxy: ' + e.sourcePrincipal
        : e.sourceWorkload ? 'The name is not proven by a certificate.' : 'It sent no certificate, or came from outside the cluster.')),
    e.threats ? h('td', null, e.threats.slice(0, 5).map(threat),
      e.threats.length > 5 && h('details', null, h('summary', null, `${e.threats.length - 5} more`), e.threats.slice(5).map(threat)))
    : h('td', { class: 'res' }, e.targets.slice(0, 5).map((t) => h('div', null, t)),
      e.targets.length > 5 && h('details', null, h('summary', null, `${e.targets.length - 5} more`), e.targets.slice(5).map((t) => h('div', null, t)))),
    h('td', null, e.count || ''),
    h('td', { class: 'nowrap' }, fmtTime(e.firstSeen), e.lastSeen !== e.firstSeen && h('div', { class: 'muted' }, 'last ' + fmtTime(e.lastSeen))));
}

function renderTraffic(list, fox) {
  fill('#security-events', [
    h('div', { class: 'muted' }, 'Recorded from the request counts of Envoy proxies. talam blocks nothing: decide yourself whether a call is expected.'),
    h('div', { class: fox.error ? 'err' : 'muted' }, !fox.on
      ? "Known bad addresses: off. With your own ThreatFox key, talam compares outside calls with ThreatFox's list, without sending any address."
      : ['ThreatFox by abuse.ch: ', fox.readAt ? `${fox.listed} addresses, last read ${fmtTime(fox.readAt)}` : 'not read yet',
        fox.error && `. The last try (${fmtTime(fox.checkedAt)}) failed: ${fox.error}`]),
    ...list.map((c) => h('div', { class: 'row mt-s' },
      h('div', { class: 'top' },
        h('strong', null, c.cluster),
        c.learningUntil && badge('Info', 'learning until ' + fmtTime(c.learningUntil)),
        c.outOfDateSince && badge('stale', 'no new counts since ' + fmtTime(c.outOfDateSince)),
        c.unreachable > 0 && badge('stale', `${c.unreachable} of ${c.proxies} proxies can't be read`),
        c.truncated && badge('stale', 'incomplete: too many different calls'),
        h('span', { class: 'spacer' }),
        c.reported && h('span', { class: 'muted' }, `${c.knownCalls} known calls`)),
      !c.reported && h('div', { class: 'muted' }, 'Off. Set spec.telemetry.enabled in the TalamAgent to turn it on.'),
      (c.reported || c.events.length > 0) && [
          c.reported && c.knownCalls === 0 && h('div', { class: 'muted' }, 'No calls seen yet. Learning starts with the first one.'),
          c.learningUntil && h('div', { class: 'muted' }, 'Learning which calls are normal. New calls are recorded as unusual after that; bursts of refused or missing-page calls already are.'),
          c.events.length
            ? h('table', null, h('tr', null, ['What', 'Who', 'Called', 'Calls', 'When'].map((t) => h('th', null, t))), c.events.map(trafficEvent))
            : h('div', { class: 'muted' }, 'Nothing unusual recorded.'),
        ])),
  ]);
}

// --- Blast radius (ADR-0014) ------------------------------------------------

const accessClass = { Open: 'Critical', Limited: 'Warning', Unknown: 'Unknown', Blocked: 'Compliant' };
const access = (a) => [badge(accessClass[a.verdict] || 'Unknown', a.verdict), h('div', { class: 'muted' }, a.why)];

function reachTargets(w) {
  const targets = w.targets || [];
  const total = w.open + w.limited + w.unknown + w.blocked;
  const count = h('div', null, `${w.open} of ${total} freely`,
    w.limited > 0 && `, ${w.limited} for some requests`, w.unknown > 0 && `, ${w.unknown} unknown`);
  if (!targets.length) return count;
  return [count, h('details', null, h('summary', null, 'which, and why'),
    h('table', null,
      h('tr', null, ['Workload', 'Pod ports', 'Access'].map((t) => h('th', null, t))),
      targets.map((t) => h('tr', null, h('td', { class: 'res' }, `${t.namespace}/${t.name}`), h('td', null, t.ports), h('td', null, access(t))))),
    targets.length < w.open + w.limited + w.unknown && h('div', { class: 'muted' }, 'Only some are listed; the counts are complete.'))];
}

// nextScan is shown only for a cluster that scans on a schedule.
const nextScan = (c) => c.connected && c.nextScanAt && h('span', { class: 'muted' }, 'next scan ' + fmtTime(c.nextScanAt));

function renderReach(clusters) {
  fill('#reach', [
    h('div', { class: 'muted' }, 'Worked out from Kubernetes NetworkPolicies and Istio policies, assuming an attacker who can skip the pod\'s own proxy. '
      + 'It can\'t tell whether your network plugin enforces NetworkPolicies. Workloads reachable from outside come first.'),
    ...(clusters.length ? clusters.map((c) => h('div', { class: 'row mt-s' },
      h('div', { class: 'top' },
        h('strong', null, c.cluster),
        !c.connected && badge('stale', 'agent not connected'),
        c.outOfDateSince && badge('stale', 'as of ' + fmtTime(c.outOfDateSince)),
        nextScan(c)),
      !c.reported
        ? h('div', { class: 'muted' }, "Not reported: this cluster's agent hasn't said what its workloads can reach. It may be older than this feature.")
        : !c.workloads.length
          ? h('div', { class: 'muted' }, 'The agent found no workloads outside the system namespaces.')
          : [c.workloads.length < c.total && h('div', { class: 'err' }, `The report was too large: ${c.workloads.length} of ${c.total} workloads are shown.`),
            h('table', null,
              h('tr', null, ['Workload', 'Other workloads', 'Internet', 'Cloud metadata', 'Kubernetes API'].map((t) => h('th', null, t))),
              c.workloads.map((w) => h('tr', null,
                h('td', null, h('div', { class: 'res' }, `${w.namespace}/${w.name}`), h('div', { class: 'muted' }, w.kind),
                  w.exposedBy && badge('Warning', 'reachable from outside'),
                  w.exposedBy && w.exposedBy.map((e) => h('div', { class: 'muted' }, e)),
                  !w.inMesh && h('div', null, badge('Info', 'not in the mesh'))),
                h('td', null, reachTargets(w)),
                h('td', null, access(w.internet)),
                h('td', null, access(w.metadata)),
                h('td', null, access(w.kubeApi), h('div', { class: 'muted' }, w.apiToken ? 'An API token is mounted.' : 'No API token is mounted.')))))])) : [empty('No clusters yet.')]),
  ]);
}

// --- Alerts (ADR-0016) -------------------------------------------------------

const destinationTypes = { webhook: 'Webhook', slack: 'Slack', pagerduty: 'PagerDuty', email: 'Email' };

function renderAlerts(list) {
  if (!list.length) {
    return fill('#alerts', empty('No alerts are sent. Add a destination to the talam-alerts Secret to hear about urgent problems without opening this page.'));
  }
  fill('#alerts', [
    h('div', { class: 'muted' }, 'Set in the talam-alerts Secret. Each destination hears about a problem once, and again when it is over.'),
    h('table', { class: 'mt-s' },
      h('tr', null, ['Destination', 'Status', 'Sends', 'Clusters', 'When', 'Waiting', 'Last delivered'].map((t) => h('th', null, t))),
      list.map((d) => h('tr', null,
        h('td', null, h('strong', null, d.name), h('div', { class: 'muted' }, destinationTypes[d.type] || '')),
        h('td', null,
          d.refused ? badge('Error', 'settings refused') : d.error ? badge('Error', 'failing')
            : d.lastSentAt ? badge('Compliant', 'working') : badge('Info', 'nothing sent yet'),
          d.error && h('div', { class: 'err' }, d.error),
          d.errorAt && h('div', { class: 'muted' }, fmtTime(d.errorAt))),
        h('td', null, d.sends.map((s) => h('div', null, s)), d.hideNames && h('div', { class: 'muted' }, 'without names')),
        h('td', null, d.clusters.map((c) => (c === '*' ? 'all' : c)).join(', ')),
        h('td', null, d.when ? (d.when === 'immediately' ? d.when : d.when + ' UTC') : ''),
        h('td', null, d.waiting),
        h('td', { class: 'nowrap' }, d.lastSentAt ? fmtTime(d.lastSentAt) : 'never')))),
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
    const [stats, incidents, proposals, compliance, policies, security, reach, traffic, alerts, diagnoses] = await Promise.all([
      j('/v1/stats'), j('/v1/incidents'), j('/v1/proposals'), j('/v1/compliance'), j('/v1/policies'), j('/v1/security'),
      activeTab === 'reach' ? j('/v1/blast-radius') : null, // can be large
      j('/v1/security/events'), j('/v1/alerts'), j('/v1/diagnoses'),
    ]);
    if (at !== signedInSince) return;
    llm = stats.llm;
    $('#provider').textContent = 'LLM: ' + (stats.llmProvider || 'unresolved')
      + (llm.held ? ' · on hold' : ` · ${llm.callsToday} of ${llm.callsPerDay} calls today`)
      + (llm.waiting > 0 ? ` · ${llm.waiting} waiting` : '')
      + (llm.nextRun ? ` · next run ${fmtTime(llm.nextRun)}` : '');
    const nonCompliant = compliance.reduce((n, c) => n + (c.report.summaries || []).filter((s) => s.status === 'NonCompliant').length, 0);
    fill('#stats', [
      ['Open incidents', stats.openIncidents],
      ['Resolved', stats.resolvedIncidents],
      ['Pending proposals', stats.pendingProposals],
      ['Applied fixes', stats.appliedProposals],
      ['Clusters', security.clusters.length],
      ['Failing policies', nonCompliant],
      ['Vulnerable clusters', security.clusters.filter((c) => [...c.versions, ...c.kubernetes].some((v) => v.verdict === 'Affected')).length],
    ].map(([l, n]) => h('div', { class: 'stat' }, h('div', { class: 'n' }, n ?? 0), h('div', { class: 'l' }, l))));
    if (changed('incidents', [incidents, selectedIncident, llm.held, llm.callsPerDay, llm.nextRun])) renderIncidents(incidents);
    if (changed('proposals', proposals)) renderProposals(proposals);
    if (changed('compliance', compliance)) renderCompliance(compliance);
    if (changed('policies', policies)) renderPolicies(policies);
    if (changed('security', security)) renderSecurity(security);
    if (reach && changed('reach', reach)) renderReach(reach);
    if (changed('traffic', [traffic, security.threatFox])) renderTraffic(traffic, security.threatFox);
    if (changed('alerts', alerts)) renderAlerts(alerts);
    if (changed('diagnoses', diagnoses)) renderDiagnoses(diagnoses);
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

// openLink follows the link of an alert: #incident=<id>, or #<tab>.
function openLink() {
  const [what, id] = location.hash.slice(1).split('=');
  if (what === 'incident' && id) {
    selectedIncident = id;
    showTab('incidents');
  } else if (document.getElementById('view-' + what)) showTab(what);
}

// --- Signing in -------------------------------------------------------------

function showLogin() {
  me = null;
  signedInSince++;
  selectedIncident = null;
  for (const k of Object.keys(rendered)) delete rendered[k];
  // Leave no cluster data on a signed-out page.
  ['#stats', '#incidents', '#incident-detail', '#proposals', '#compliance', '#policies',
    '#security-sources', '#security-clusters', '#security-events', '#security-bulletins', '#security-kubernetes', '#reach', '#alerts', '#diagnoses'].forEach((s) => fill(s, []));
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
  openLink();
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
  document.querySelectorAll('#tabs button').forEach((b) => b.addEventListener('click', () => {
    showTab(b.dataset.tab);
    if (b.dataset.tab === 'reach') refresh();
  }));
  showTab(activeTab);
  window.addEventListener('hashchange', () => { openLink(); refresh(); });
  j('/v1/whoami').then(showApp, showLogin);
  setInterval(refresh, 5000);
});
