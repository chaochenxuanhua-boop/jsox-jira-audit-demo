'use strict';

const Resolver = require('@forge/resolver').default || require('@forge/resolver');
const forgeApiModule = require('@forge/api');
const api = forgeApiModule.default || forgeApiModule;
const { route, storage } = forgeApiModule;

const {
  mergeOrgConfig,
  evaluateLicense,
  buildChangeControlLedger,
  buildAccessReviewLedger,
  verifyCanonicalLedgerDigest
} = require('./auditEngine');

const resolver = new Resolver();

const STORAGE_KEYS = Object.freeze({
  ORG_CONFIG: 'jsox_org_audit_config_v1',
  SNAPSHOT_LOG: 'jsox_immutable_snapshot_log_v1',
  REVIEW_DECISIONS_PREFIX: 'isms_review_decisions_v1:'
});

function sanitizeProjectKey(rawKey) {
  const cleaned = String(rawKey || '').trim().toUpperCase();
  if (!/^[A-Z][A-Z0-9_]{0,19}$/.test(cleaned)) {
    throw new Error(`不正なJiraプロジェクトキー形式です: ${rawKey}`);
  }
  return cleaned;
}

async function fetchJsonAsApp(jiraRoute, options = {}) {
  const response = await api.asApp().requestJira(jiraRoute, {
    headers: {
      Accept: 'application/json',
      ...(options.body ? { 'Content-Type': 'application/json' } : {}),
      ...(options.headers || {})
    },
    method: options.method || 'GET',
    body: options.body ? JSON.stringify(options.body) : undefined
  });

  if (!response.ok) {
    const errorText = await response.text();
    throw new Error(`Jira API Error (${response.status}): ${errorText.slice(0, 240)}`);
  }
  return response.json();
}

async function countActiveHumanUsers() {
  const users = await fetchJsonAsApp(route`/rest/api/3/users/search?maxResults=50`);
  if (!Array.isArray(users)) {
    return { count: 0, usersMap: {} };
  }
  const usersMap = {};
  let humanActiveCount = 0;
  for (const user of users) {
    if (!user || !user.accountId) {
      continue;
    }
    usersMap[user.accountId] = {
      accountId: user.accountId,
      displayName: user.displayName || 'Unknown User',
      accountType: user.accountType || 'atlassian',
      active: Boolean(user.active)
    };
    if (user.active && (user.accountType === 'atlassian' || !user.accountType)) {
      humanActiveCount += 1;
    }
  }
  return { count: humanActiveCount, usersMap };
}

async function searchIssuesWithChangelog(projectKey, versionName, dateFrom, dateTo, maxResults) {
  const clauses = [`project = "${projectKey}"`];
  if (versionName && versionName !== 'ALL') {
    const safeVersion = String(versionName).replace(/"/g, '\\"');
    clauses.push(`fixVersion = "${safeVersion}"`);
  }
  if (dateFrom && /^\d{4}-\d{2}-\d{2}$/.test(dateFrom)) {
    clauses.push(`updated >= "${dateFrom}"`);
  }
  if (dateTo && /^\d{4}-\d{2}-\d{2}$/.test(dateTo)) {
    clauses.push(`updated <= "${dateTo} 23:59"`);
  }

  const jql = `${clauses.join(' AND ')} ORDER BY updated DESC`;
  const requestedFields = [
    'summary',
    'issuetype',
    'status',
    'priority',
    'creator',
    'reporter',
    'assignee',
    'created',
    'updated',
    'resolutiondate',
    'fixVersions',
    'labels'
  ];

  try {
    const modernResult = await fetchJsonAsApp(route`/rest/api/3/search/jql`, {
      method: 'POST',
      body: {
        jql,
        maxResults: Math.min(Number(maxResults) || 100, 200),
        fields: requestedFields,
        expand: 'changelog'
      }
    });
    if (modernResult && Array.isArray(modernResult.issues)) {
      return modernResult.issues;
    }
  } catch (_modernEndpointErr) {
    const legacyResult = await fetchJsonAsApp(
      route`/rest/api/3/search?jql=${jql}&maxResults=${String(
        Math.min(Number(maxResults) || 100, 100)
      )}&expand=changelog`
    );
    if (legacyResult && Array.isArray(legacyResult.issues)) {
      return legacyResult.issues;
    }
  }

  return [];
}

async function appendAuditSnapshotRecord(entry) {
  const existing = (await storage.get(STORAGE_KEYS.SNAPSHOT_LOG)) || [];
  const list = Array.isArray(existing) ? existing : [];
  const updated = [entry, ...list].slice(0, 50);
  await storage.set(STORAGE_KEYS.SNAPSHOT_LOG, updated);
  return updated;
}

resolver.define('getInitialContext', async ({ context }) => {
  const savedConfig = await storage.get(STORAGE_KEYS.ORG_CONFIG);
  const orgConfig = mergeOrgConfig(savedConfig);
  const { count: activeUserCount } = await countActiveHumanUsers();
  const allowEvalFallback = process.env.FORGE_STRICT_LICENSE_BLOCK !== 'true';
  const licenseInfo = evaluateLicense(context, activeUserCount, allowEvalFallback);

  const projectsPayload = await fetchJsonAsApp(route`/rest/api/3/project/search?maxResults=50`);
  const projects = Array.isArray(projectsPayload.values)
    ? projectsPayload.values.map((p) => ({
        id: String(p.id),
        key: String(p.key),
        name: String(p.name),
        projectTypeKey: String(p.projectTypeKey || 'software')
      }))
    : [];

  const contextProjectKey =
    context &&
    context.extension &&
    context.extension.project &&
    context.extension.project.key
      ? String(context.extension.project.key)
      : projects[0]
        ? projects[0].key
        : null;

  const snapshotHistory = (await storage.get(STORAGE_KEYS.SNAPSHOT_LOG)) || [];

  return {
    runtimeMode: 'FORGE_CLOUD',
    runsOnAtlassian: true,
    externalEgressCount: 0,
    licenseInfo,
    orgConfig,
    projects,
    activeProjectKey: contextProjectKey,
    snapshotHistory: Array.isArray(snapshotHistory) ? snapshotHistory.slice(0, 15) : []
  };
});

resolver.define('saveOrgAuditConfig', async ({ payload }) => {
  const incoming = payload && payload.orgConfig ? payload.orgConfig : {};
  const merged = mergeOrgConfig(incoming);
  await storage.set(STORAGE_KEYS.ORG_CONFIG, merged);
  return {
    saved: true,
    orgConfig: merged,
    savedAt: new Date().toISOString()
  };
});

resolver.define('generateChangeControlLedger', async ({ payload, context }) => {
  const projectKey = sanitizeProjectKey(
    (payload && payload.projectKey) ||
      (context && context.extension && context.extension.project && context.extension.project.key)
  );
  const versionFilter = (payload && payload.versionName) || 'ALL';
  const dateFrom = (payload && payload.dateFrom) || '';
  const dateTo = (payload && payload.dateTo) || '';

  const savedConfig = await storage.get(STORAGE_KEYS.ORG_CONFIG);
  const orgConfig = mergeOrgConfig(savedConfig);
  const { count: activeUserCount } = await countActiveHumanUsers();
  const licenseInfo = evaluateLicense(
    context,
    activeUserCount,
    process.env.FORGE_STRICT_LICENSE_BLOCK !== 'true'
  );

  if (licenseInfo.maxExportRows === 0) {
    throw new Error(licenseInfo.modeLabel);
  }

  const [projectMeta, versionsRaw, issues] = await Promise.all([
    fetchJsonAsApp(route`/rest/api/3/project/${projectKey}`),
    fetchJsonAsApp(route`/rest/api/3/project/${projectKey}/version?orderBy=-releaseDate`),
    searchIssuesWithChangelog(
      projectKey,
      versionFilter,
      dateFrom,
      dateTo,
      licenseInfo.maxExportRows
    )
  ]);

  const versions = Array.isArray(versionsRaw) ? versionsRaw : [];
  const ledger = buildChangeControlLedger({
    projectKey,
    projectName: (projectMeta && projectMeta.name) || projectKey,
    versions,
    issues,
    orgConfig,
    licenseInfo,
    generatedAt: new Date().toISOString()
  });

  await appendAuditSnapshotRecord({
    snapshotId: `SNAP-CHG-${Date.now()}`,
    ledgerType: 'CHANGE_CONTROL',
    documentNo: ledger.documentNo,
    projectKey: ledger.projectKey,
    generatedAt: ledger.generatedAt,
    generatedAtJst: ledger.generatedAtJst,
    recordCount: ledger.rows.length,
    auditHash: ledger.auditHash
  });

  return ledger;
});

resolver.define('generateAccessReviewLedger', async ({ payload, context }) => {
  const projectKey = sanitizeProjectKey(
    (payload && payload.projectKey) ||
      (context && context.extension && context.extension.project && context.extension.project.key)
  );

  const savedConfig = await storage.get(STORAGE_KEYS.ORG_CONFIG);
  const orgConfig = mergeOrgConfig(savedConfig);
  const { count: activeUserCount, usersMap } = await countActiveHumanUsers();
  const licenseInfo = evaluateLicense(
    context,
    activeUserCount,
    process.env.FORGE_STRICT_LICENSE_BLOCK !== 'true'
  );

  if (licenseInfo.maxExportRows === 0) {
    throw new Error(licenseInfo.modeLabel);
  }

  const [projectMeta, roleMap, recentIssues] = await Promise.all([
    fetchJsonAsApp(route`/rest/api/3/project/${projectKey}`),
    fetchJsonAsApp(route`/rest/api/3/project/${projectKey}/role`),
    searchIssuesWithChangelog(projectKey, 'ALL', '', '', 100)
  ]);

  let permissionSchemeName = 'Standard Permission Scheme';
  try {
    const permScheme = await fetchJsonAsApp(
      route`/rest/api/3/project/${projectKey}/permissionscheme`
    );
    if (permScheme && permScheme.name) {
      permissionSchemeName = String(permScheme.name);
    }
  } catch (_permErr) {
    permissionSchemeName = 'Project Default Permission Scheme';
  }

  const roleEntries = roleMap && typeof roleMap === 'object' ? Object.entries(roleMap) : [];
  const roleDetails = [];

  for (const [roleLabel, roleUrl] of roleEntries) {
    const match = String(roleUrl).match(/\/role\/(\d+)$/);
    if (!match) {
      continue;
    }
    const roleId = match[1];
    const detail = await fetchJsonAsApp(route`/rest/api/3/project/${projectKey}/role/${roleId}`);
    roleDetails.push({
      id: roleId,
      name: (detail && detail.name) || roleLabel,
      actors: (detail && Array.isArray(detail.actors) && detail.actors) || []
    });
  }

  const lastActivityByAccount = {};
  const recordActivity = (accountId, ts) => {
    if (!accountId || !ts) {
      return;
    }
    const prev = lastActivityByAccount[accountId];
    if (!prev || new Date(ts).getTime() > new Date(prev).getTime()) {
      lastActivityByAccount[accountId] = ts;
    }
  };

  for (const issue of recentIssues) {
    const f = issue.fields || {};
    if (f.reporter && f.reporter.accountId) {
      recordActivity(f.reporter.accountId, f.created);
    }
    if (f.assignee && f.assignee.accountId) {
      recordActivity(f.assignee.accountId, f.updated);
    }
    const histories =
      issue.changelog && Array.isArray(issue.changelog.histories) ? issue.changelog.histories : [];
    for (const h of histories) {
      if (h.author && h.author.accountId) {
        recordActivity(h.author.accountId, h.created);
      }
    }
  }

  const decisionKey = `${STORAGE_KEYS.REVIEW_DECISIONS_PREFIX}${projectKey}`;
  const savedDecisions = (await storage.get(decisionKey)) || {};
  const incomingDecisions =
    payload && payload.reviewDecisions && typeof payload.reviewDecisions === 'object'
      ? payload.reviewDecisions
      : {};
  const mergedDecisions = { ...savedDecisions, ...incomingDecisions };

  if (Object.keys(incomingDecisions).length > 0) {
    await storage.set(decisionKey, mergedDecisions);
  }

  const ledger = buildAccessReviewLedger({
    projectKey,
    projectName: `${(projectMeta && projectMeta.name) || projectKey} (${permissionSchemeName})`,
    roleDetails,
    usersMap,
    lastActivityByAccount,
    reviewDecisions: mergedDecisions,
    orgConfig,
    licenseInfo,
    generatedAt: new Date().toISOString()
  });

  await appendAuditSnapshotRecord({
    snapshotId: `SNAP-ACC-${Date.now()}`,
    ledgerType: 'ACCESS_REVIEW',
    documentNo: ledger.documentNo,
    projectKey: ledger.projectKey,
    generatedAt: ledger.generatedAt,
    generatedAtJst: ledger.generatedAtJst,
    recordCount: ledger.rows.length,
    auditHash: ledger.auditHash
  });

  return ledger;
});

resolver.define('verifyLedgerHash', async ({ payload }) => {
  const canonicalPayload = payload && payload.canonicalPayload ? payload.canonicalPayload : null;
  const expectedHash = payload && payload.expectedHash ? payload.expectedHash : '';
  return verifyCanonicalLedgerDigest(canonicalPayload, expectedHash);
});

resolver.define('getAuditSnapshotHistory', async () => {
  const history = (await storage.get(STORAGE_KEYS.SNAPSHOT_LOG)) || [];
  return {
    snapshots: Array.isArray(history) ? history : []
  };
});

exports.handler = resolver.getDefinitions();
