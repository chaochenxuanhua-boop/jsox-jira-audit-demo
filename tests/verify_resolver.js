'use strict';

const assert = require('assert');
const fs = require('fs');
const path = require('path');
const Module = require('module');

const ROOT = path.resolve(__dirname, '..');

/* 1. Verify manifest.yml structure & Runs-on-Atlassian zero-egress compliance */
const manifestRaw = fs.readFileSync(path.join(ROOT, 'manifest.yml'), 'utf8');
assert(manifestRaw.includes('jira:projectPage:'), 'manifest.yml must declare jira:projectPage');
assert(manifestRaw.includes('jira:adminPage:'), 'manifest.yml must declare jira:adminPage');
assert(manifestRaw.includes('path: static/audit-ui'), 'manifest.yml must bind static/audit-ui');
assert(manifestRaw.includes('read:jira-work'), 'manifest.yml must include read:jira-work');
assert(manifestRaw.includes('read:jira-user'), 'manifest.yml must include read:jira-user');
assert(manifestRaw.includes('storage:app'), 'manifest.yml must include storage:app');
assert(!manifestRaw.includes('external:') || !manifestRaw.includes('fetch:'), 'Zero external fetch egress required');

/* 2. Load sample dataset & test auditEngine.js directly */
const dataset = JSON.parse(
  fs.readFileSync(path.join(ROOT, 'static', 'audit-ui', 'data', 'sample_jsox_dataset.json'), 'utf8')
);
const engine = require(path.join(ROOT, 'src', 'auditEngine.js'));

const payScenario = dataset.scenarios['PRJ-PAY'];
const changeLedger = engine.buildChangeControlLedger({
  projectKey: payScenario.projectKey,
  projectName: payScenario.projectName,
  versions: payScenario.versions,
  issues: payScenario.issues,
  orgConfig: payScenario.orgConfig,
  licenseInfo: engine.evaluateLicense({ license: { isActive: true } }, 45, true),
  generatedAt: payScenario.referenceTimestamp
});

assert.strictEqual(changeLedger.rows.length, 8, 'PRJ-PAY must analyze all 8 issues');
assert.strictEqual(changeLedger.metrics.sodViolationCount, 1, 'Must flag PAY-1408 self-approval (ITGC-C02)');
assert.strictEqual(changeLedger.metrics.missingApprovalCount, 1, 'Must flag PAY-1422 missing approval (ITGC-C01)');
assert.strictEqual(changeLedger.metrics.retroactiveCount, 1, 'Must flag PAY-1415 emergency retroactive approval (ITGC-C03)');
assert.strictEqual(changeLedger.auditHash.length, 64, 'SHA-256 auditHash must be 64 hex chars');

/* Deterministic canonical hash invariance check */
const reorderedObjA = { b: [2, { z: '日本語監査', a: 1 }], a: true };
const reorderedObjB = { a: true, b: [2, { a: 1, z: '日本語監査' }] };
assert.strictEqual(
  engine.sha256Hex(reorderedObjA),
  engine.sha256Hex(reorderedObjB),
  'Canonical SHA-256 must be invariant to key order'
);

const validCheck = engine.verifyCanonicalLedgerDigest(changeLedger.canonicalPayload, changeLedger.auditHash);
assert.strictEqual(validCheck.valid, true, 'Untampered canonical payload must verify true');

const tamperedPayload = JSON.parse(JSON.stringify(changeLedger.canonicalPayload));
tamperedPayload.rowDigests[0].controlVerdict = 'FORGED_OK';
const invalidCheck = engine.verifyCanonicalLedgerDigest(tamperedPayload, changeLedger.auditHash);
assert.strictEqual(invalidCheck.valid, false, 'Tampered canonical payload must be rejected');

/* Access review checks */
const accessLedger = engine.buildAccessReviewLedger({
  projectKey: payScenario.projectKey,
  projectName: payScenario.projectName,
  roleDetails: payScenario.accessReview.roleDetails,
  usersMap: payScenario.accessReview.usersMap,
  orgConfig: payScenario.orgConfig,
  licenseInfo: engine.evaluateLicense({ license: { isActive: false } }, 8, true),
  generatedAt: payScenario.referenceTimestamp
});

assert.strictEqual(accessLedger.licenseInfo.tier, 'FREE_MICRO_TEAM', '<=10 users must qualify for Free tier');
assert.strictEqual(accessLedger.metrics.inactiveRemnantCount, 1, 'Must detect deactivated contractor ext-kato-09');
assert.strictEqual(accessLedger.metrics.dormantCount, 1, 'Must detect dormant user emp-ito-05');

/* 3. Mock @forge/api and @forge/resolver to integration-test src/index.js */
const memoryStore = new Map();
const registeredHandlers = {};

class MockResolver {
  define(name, fn) {
    registeredHandlers[name] = fn;
  }
  getDefinitions() {
    return registeredHandlers;
  }
}

const mockForgeApi = {
  route: (strings, ...values) => strings.reduce((acc, s, i) => acc + s + (values[i] !== undefined ? values[i] : ''), ''),
  storage: {
    get: async (k) => memoryStore.get(k),
    set: async (k, v) => {
      memoryStore.set(k, v);
    }
  },
  asApp: () => ({
    requestJira: async (jiraPath) => {
      let bodyObj = {};
      if (jiraPath.includes('/users/search')) {
        bodyObj = Object.entries(payScenario.accessReview.usersMap).map(([accountId, u]) => ({
          accountId,
          ...u
        }));
      } else if (jiraPath.includes('/project/search')) {
        bodyObj = { values: [{ id: '1', key: 'PAY', name: payScenario.projectName, projectTypeKey: 'software' }] };
      } else if (jiraPath.endsWith('/project/PAY')) {
        bodyObj = { id: '1', key: 'PAY', name: payScenario.projectName };
      } else if (jiraPath.includes('/version')) {
        bodyObj = payScenario.versions;
      } else if (jiraPath.includes('/search/jql') || jiraPath.includes('/search?')) {
        bodyObj = { issues: payScenario.issues };
      } else if (jiraPath.endsWith('/project/PAY/role')) {
        bodyObj = {
          Administrators: 'https://example.atlassian.net/rest/api/3/project/PAY/role/10001',
          Approvers: 'https://example.atlassian.net/rest/api/3/project/PAY/role/10002',
          Developers: 'https://example.atlassian.net/rest/api/3/project/PAY/role/10003'
        };
      } else if (jiraPath.includes('/role/')) {
        const roleId = jiraPath.split('/role/')[1];
        bodyObj = payScenario.accessReview.roleDetails.find((r) => r.id === roleId) || { name: 'Role', actors: [] };
      } else if (jiraPath.includes('/permissionscheme')) {
        bodyObj = { name: 'J-SOX Strict Permission Scheme' };
      }
      return {
        ok: true,
        status: 200,
        json: async () => bodyObj,
        text: async () => JSON.stringify(bodyObj)
      };
    }
  })
};

const originalLoad = Module._load;
Module._load = function (request, parent, isMain) {
  if (request === '@forge/resolver') {
    return MockResolver;
  }
  if (request === '@forge/api') {
    return mockForgeApi;
  }
  return originalLoad.apply(this, [request, parent, isMain]);
};

const forgeApp = require(path.join(ROOT, 'src', 'index.js'));
assert(typeof forgeApp.handler === 'object', 'index.js must export handler definitions');

(async () => {
  const initRes = await registeredHandlers.getInitialContext({
    context: {
      license: { isActive: true, isEvaluation: false },
      extension: { project: { key: 'PAY' } }
    }
  });
  assert.strictEqual(initRes.runsOnAtlassian, true);
  assert.strictEqual(initRes.activeProjectKey, 'PAY');

  const chgRes = await registeredHandlers.generateChangeControlLedger({
    payload: { projectKey: 'PAY', versionName: 'ALL' },
    context: { license: { isActive: true } }
  });
  assert.strictEqual(chgRes.rows.length, 8);
  assert.strictEqual(chgRes.auditHash.length, 64);

  const accRes = await registeredHandlers.generateAccessReviewLedger({
    payload: { projectKey: 'PAY', reviewDecisions: { 'ext-kato-09': '即時剥奪手配済' } },
    context: { license: { isActive: false } }
  });
  assert(accRes.rows.length >= 5);
  assert.strictEqual(accRes.licenseInfo.tier, 'FREE_MICRO_TEAM');

  const histRes = await registeredHandlers.getAuditSnapshotHistory({});
  assert.strictEqual(histRes.snapshots.length, 2, 'Two immutable snapshots should be persisted in storage');

  /* 4. Verify index.html & app.js DOM ID binding completeness */
  const htmlRaw = fs.readFileSync(path.join(ROOT, 'static', 'audit-ui', 'index.html'), 'utf8');
  const appJsRaw = fs.readFileSync(path.join(ROOT, 'static', 'audit-ui', 'app.js'), 'utf8');
  const idMatches = [...appJsRaw.matchAll(/getElementById\('([^']+)'\)/g)].map((m) => m[1]);
  const missingIds = idMatches.filter((id) => !htmlRaw.includes(`id="${id}"`));
  assert.strictEqual(missingIds.length, 0, `Missing DOM IDs in index.html: ${missingIds.join(', ')}`);

  /* 5. Verify package.json & workflow files exist and parse cleanly */
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  assert(pkg.dependencies['@forge/api'], 'package.json must declare @forge/api');
  assert(pkg.dependencies['@forge/resolver'], 'package.json must declare @forge/resolver');

  console.log(
    `[PASS] All J-SOX Forge Resolver, SHA-256 Digest, ITGC/ISMS & ${idMatches.length} DOM bindings verified (100%).`
  );
})().catch((err) => {
  console.error('[FAIL]', err);
  process.exit(1);
});
