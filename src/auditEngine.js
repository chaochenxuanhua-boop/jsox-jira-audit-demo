'use strict';

const crypto = require('crypto');

const DEFAULT_ORG_CONFIG = Object.freeze({
  companyName: '株式会社スマートクラウド・テクノロジーズ',
  addresseeFirm: '有限責任監査法人トーマツ 御中',
  fiscalPeriod: '2026年4月1日 〜 2027年3月31日（第14期）',
  systemName: '基幹決済・請求管理システム（Jira Cloud 変更管理統制基盤）',
  documentNumberPrefix: 'ITGC-CHG-2026',
  stampTitles: ['内部監査室長', '情報システム部長', '開発責任者', '起票・検証担当'],
  approvedStatuses: [
    'Approved',
    'Ready for Deploy',
    'Release Approved',
    '承認済',
    '本番リリース承認済',
    'CAB承認済'
  ],
  deployedStatuses: [
    'Released',
    'Deployed',
    'Done',
    'Production',
    '本番反映済',
    'リリース完了',
    '完了'
  ],
  emergencyKeywords: ['hotfix', 'emergency', 'urgent', '緊急', '障害対応', '特例'],
  dormantThresholdDays: 90,
  privilegedRolePatterns: ['admin', 'administrator', '管理者', 'システム管理', '特権'],
  approverRolePatterns: ['approver', 'cab', 'release manager', '承認', '統制', '責任者'],
  developerRolePatterns: ['developer', 'engineer', 'member', '開発', '実装']
});

function canonicalStringify(value) {
  if (value === null || value === undefined) {
    return 'null';
  }
  if (typeof value === 'number') {
    return Number.isFinite(value) ? JSON.stringify(value) : 'null';
  }
  if (typeof value === 'boolean' || typeof value === 'string') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    const serializedItems = value.map((item) => canonicalStringify(item));
    return '[' + serializedItems.join(',') + ']';
  }
  if (typeof value === 'object') {
    const keys = Object.keys(value)
      .filter((k) => value[k] !== undefined)
      .sort();
    const pairs = keys.map((k) => JSON.stringify(k) + ':' + canonicalStringify(value[k]));
    return '{' + pairs.join(',') + '}';
  }
  return JSON.stringify(String(value));
}

function sha256Hex(input) {
  const normalized = typeof input === 'string' ? input : canonicalStringify(input);
  return crypto.createHash('sha256').update(Buffer.from(normalized, 'utf8')).digest('hex');
}

function normalizeIsoTimestamp(rawTs) {
  if (!rawTs) {
    return null;
  }
  const parsed = new Date(rawTs);
  if (Number.isNaN(parsed.getTime())) {
    return String(rawTs);
  }
  return parsed.toISOString();
}

function formatJstDisplay(rawTs) {
  if (!rawTs) {
    return '未記録';
  }
  const parsed = new Date(rawTs);
  if (Number.isNaN(parsed.getTime())) {
    return String(rawTs);
  }
  const jstMillis = parsed.getTime() + 9 * 60 * 60 * 1000;
  const jst = new Date(jstMillis);
  const yyyy = jst.getUTCFullYear();
  const mm = String(jst.getUTCMonth() + 1).padStart(2, '0');
  const dd = String(jst.getUTCDate()).padStart(2, '0');
  const hh = String(jst.getUTCHours()).padStart(2, '0');
  const mi = String(jst.getUTCMinutes()).padStart(2, '0');
  return `${yyyy}-${mm}-${dd} ${hh}:${mi} JST`;
}

function matchesAnyCI(target, patterns) {
  if (!target) {
    return false;
  }
  const lower = String(target).toLowerCase();
  return patterns.some((p) => lower.includes(String(p).toLowerCase()));
}

function evaluateLicense(context, activeUserCount, allowEvalFallback = true) {
  const license = context && context.license ? context.license : null;
  const userCount = typeof activeUserCount === 'number' && activeUserCount >= 0 ? activeUserCount : 0;

  if (license && license.isActive === true) {
    return {
      isActive: true,
      tier: license.isEvaluation ? 'MARKETPLACE_TRIAL' : 'MARKETPLACE_PAID',
      modeLabel: license.isEvaluation
        ? 'Atlassian Marketplace 評価ライセンス（全機能有効）'
        : 'Atlassian Marketplace 正規商用ライセンス',
      activeUserCount: userCount,
      isFreeTierEligible: userCount > 0 && userCount <= 10,
      maxExportRows: 5000,
      watermarkRequired: false
    };
  }

  if (userCount > 0 && userCount <= 10) {
    return {
      isActive: true,
      tier: 'FREE_MICRO_TEAM',
      modeLabel: `小規模チーム無償枠（アクティブ ${userCount} 名 <= 10名上限）`,
      activeUserCount: userCount,
      isFreeTierEligible: true,
      maxExportRows: 500,
      watermarkRequired: false
    };
  }

  if (allowEvalFallback) {
    return {
      isActive: false,
      tier: 'SAMPLE_EVALUATION_FALLBACK',
      modeLabel: '監査プレビュー評価モード（最大25件出力・ライセンス有効化で上限解除）',
      activeUserCount: userCount,
      isFreeTierEligible: false,
      maxExportRows: 25,
      watermarkRequired: true
    };
  }

  return {
    isActive: false,
    tier: 'UNLICENSED_BLOCKED',
    modeLabel: 'ライセンス未有効（Atlassian管理画面よりサブスクリプションを有効化してください）',
    activeUserCount: userCount,
    isFreeTierEligible: false,
    maxExportRows: 0,
    watermarkRequired: true
  };
}

function mergeOrgConfig(savedConfig) {
  if (!savedConfig || typeof savedConfig !== 'object') {
    return { ...DEFAULT_ORG_CONFIG, stampTitles: [...DEFAULT_ORG_CONFIG.stampTitles] };
  }
  return {
    ...DEFAULT_ORG_CONFIG,
    ...savedConfig,
    stampTitles:
      Array.isArray(savedConfig.stampTitles) && savedConfig.stampTitles.length === 4
        ? savedConfig.stampTitles.map((s) => String(s))
        : [...DEFAULT_ORG_CONFIG.stampTitles],
    approvedStatuses:
      Array.isArray(savedConfig.approvedStatuses) && savedConfig.approvedStatuses.length > 0
        ? savedConfig.approvedStatuses.map((s) => String(s))
        : [...DEFAULT_ORG_CONFIG.approvedStatuses],
    deployedStatuses:
      Array.isArray(savedConfig.deployedStatuses) && savedConfig.deployedStatuses.length > 0
        ? savedConfig.deployedStatuses.map((s) => String(s))
        : [...DEFAULT_ORG_CONFIG.deployedStatuses]
  };
}

function analyzeIssueChangeControl(issue, rawConfig) {
  const orgConfig = mergeOrgConfig(rawConfig);
  const fields = issue.fields || {};
  const histories =
    issue.changelog && Array.isArray(issue.changelog.histories)
      ? [...issue.changelog.histories].sort(
          (a, b) => new Date(a.created || 0).getTime() - new Date(b.created || 0).getTime()
        )
      : [];

  const requesterUser = fields.reporter || fields.creator || {};
  const assigneeUser = fields.assignee || requesterUser || {};

  const requester = {
    accountId: requesterUser.accountId || 'unknown-requester',
    displayName: requesterUser.displayName || '未設定（起票者）',
    emailAddress: requesterUser.emailAddress || ''
  };
  const developer = {
    accountId: assigneeUser.accountId || requester.accountId,
    displayName: assigneeUser.displayName || requester.displayName
  };

  const fixVersions = Array.isArray(fields.fixVersions)
    ? fields.fixVersions.map((v) => ({
        id: String(v.id || v.name || ''),
        name: String(v.name || '未割当'),
        released: Boolean(v.released),
        releaseDate: v.releaseDate || null
      }))
    : [];

  const primaryVersion = fixVersions.length > 0 ? fixVersions[0].name : '未割当リリース';
  const labels = Array.isArray(fields.labels) ? fields.labels.map(String) : [];
  const summary = String(fields.summary || '');
  const issueType = (fields.issuetype && fields.issuetype.name) || '変更要求';
  const currentStatus = (fields.status && fields.status.name) || '不明';

  const isEmergencyChange =
    matchesAnyCI(summary, orgConfig.emergencyKeywords) ||
    matchesAnyCI(primaryVersion, orgConfig.emergencyKeywords) ||
    labels.some((lbl) => matchesAnyCI(lbl, orgConfig.emergencyKeywords));

  const auditDiffTrail = [];
  let approvalEvent = null;
  let deployEvent = null;

  for (const history of histories) {
    const author = history.author || {};
    const eventTimeIso = normalizeIsoTimestamp(history.created);
    const items = Array.isArray(history.items) ? history.items : [];

    for (const item of items) {
      const fieldName = String(item.field || '');
      const fromStr = item.fromString !== undefined && item.fromString !== null ? String(item.fromString) : '';
      const toStr = item.toString !== undefined && item.toString !== null ? String(item.toString) : '';

      auditDiffTrail.push({
        timestamp: eventTimeIso,
        timestampJst: formatJstDisplay(eventTimeIso),
        actorAccountId: author.accountId || 'system',
        actorName: author.displayName || 'System Automation',
        field: fieldName,
        fromValue: fromStr,
        toValue: toStr
      });

      const isStatusField = fieldName.toLowerCase() === 'status' || fieldName === 'ステータス';
      const isApprovalCustomField =
        fieldName.toLowerCase().includes('approval') || fieldName.includes('承認');

      if (
        (isStatusField && orgConfig.approvedStatuses.some((s) => s.toLowerCase() === toStr.toLowerCase())) ||
        (isApprovalCustomField && matchesAnyCI(toStr, ['approved', '承認']))
      ) {
        approvalEvent = {
          approverAccountId: author.accountId || 'unknown-approver',
          approverName: author.displayName || '不明承認者',
          approvedAt: eventTimeIso,
          approvedAtJst: formatJstDisplay(eventTimeIso),
          transitionDiff: `[${fromStr || '未設定'}] → [${toStr}]`
        };
      }

      if (
        isStatusField &&
        orgConfig.deployedStatuses.some((s) => s.toLowerCase() === toStr.toLowerCase())
      ) {
        deployEvent = {
          deployerAccountId: author.accountId || 'unknown-deployer',
          deployerName: author.displayName || '不明実施者',
          deployedAt: eventTimeIso,
          deployedAtJst: formatJstDisplay(eventTimeIso),
          transitionDiff: `[${fromStr || '未設定'}] → [${toStr}]`
        };
      }
    }
  }

  if (
    !deployEvent &&
    orgConfig.deployedStatuses.some((s) => s.toLowerCase() === currentStatus.toLowerCase())
  ) {
    const fallbackDeployTs = normalizeIsoTimestamp(fields.resolutiondate || fields.updated);
    deployEvent = {
      deployerAccountId: developer.accountId,
      deployerName: developer.displayName,
      deployedAt: fallbackDeployTs,
      deployedAtJst: formatJstDisplay(fallbackDeployTs),
      transitionDiff: `[ステータス確定] → [${currentStatus}]`
    };
  }

  const isDeployed = Boolean(deployEvent);
  const hasApproval = Boolean(approvalEvent);

  const isSelfApproved =
    hasApproval &&
    (approvalEvent.approverAccountId === requester.accountId ||
      approvalEvent.approverAccountId === developer.accountId);

  let isRetroactiveApproval = false;
  if (hasApproval && isDeployed && approvalEvent.approvedAt && deployEvent.deployedAt) {
    isRetroactiveApproval =
      new Date(approvalEvent.approvedAt).getTime() > new Date(deployEvent.deployedAt).getTime();
  }

  const controlFindings = [];
  let controlVerdict = 'COMPLIANT';
  let controlVerdictLabel = '適合（統制有効）';

  if (isDeployed && !hasApproval) {
    controlVerdict = 'NON_COMPLIANT';
    controlVerdictLabel = '不備：承認証跡欠落 [C-01]';
    controlFindings.push({
      code: 'ITGC-C01',
      severity: 'HIGH',
      message: '本番反映済ステータスですが、変更承認ゲート通過履歴（Changelog）が存在しません。'
    });
  }

  if (isSelfApproved) {
    controlVerdict = 'NON_COMPLIANT';
    controlVerdictLabel = '不備：職務分掌抵触（自己承認）[C-02]';
    controlFindings.push({
      code: 'ITGC-C02',
      severity: 'HIGH',
      message: `起票または開発担当者（${developer.displayName}）と変更承認者（${approvalEvent.approverName}）が同一アカウントです。`
    });
  }

  if (isRetroactiveApproval) {
    if (isEmergencyChange && controlVerdict === 'COMPLIANT') {
      controlVerdict = 'CONDITIONAL_EMERGENCY';
      controlVerdictLabel = '要確認：緊急変更（事後承認手続済）[C-03]';
      controlFindings.push({
        code: 'ITGC-C03-EMG',
        severity: 'MEDIUM',
        message: '本番リリース後に事後承認が記録されています。緊急変更申請書との突合を確認してください。'
      });
    } else {
      controlVerdict = 'NON_COMPLIANT';
      controlVerdictLabel = '不備：リリース後の事後承認 [C-03]';
      controlFindings.push({
        code: 'ITGC-C03',
        severity: 'HIGH',
        message: '通常変更にもかかわらず、本番反映完了日時より後に承認が記録されています。'
      });
    }
  }

  if (!isDeployed && controlVerdict === 'COMPLIANT') {
    controlVerdict = 'IN_PROGRESS';
    controlVerdictLabel = hasApproval ? 'リリース待機（承認済）' : '変更作業中（未リリース）';
  }

  const rowCore = {
    issueKey: String(issue.key || ''),
    summary,
    issueType,
    changeCategory: isEmergencyChange ? '緊急変更（Hotfix）' : '通常変更',
    releaseVersion: primaryVersion,
    currentStatus,
    createdAt: normalizeIsoTimestamp(fields.created),
    requesterAccountId: requester.accountId,
    requesterName: requester.displayName,
    developerAccountId: developer.accountId,
    developerName: developer.displayName,
    approverAccountId: approvalEvent ? approvalEvent.approverAccountId : null,
    approverName: approvalEvent ? approvalEvent.approverName : '未承認',
    approvedAt: approvalEvent ? approvalEvent.approvedAt : null,
    approvalDiff: approvalEvent ? approvalEvent.transitionDiff : '承認履歴なし',
    deployerAccountId: deployEvent ? deployEvent.deployerAccountId : null,
    deployerName: deployEvent ? deployEvent.deployerName : '未実施',
    deployedAt: deployEvent ? deployEvent.deployedAt : null,
    deployDiff: deployEvent ? deployEvent.transitionDiff : '未反映',
    controlVerdict
  };

  const rowHash = sha256Hex(rowCore);

  return {
    ...rowCore,
    createdAtJst: formatJstDisplay(rowCore.createdAt),
    approvedAtJst: approvalEvent ? approvalEvent.approvedAtJst : '未承認',
    deployedAtJst: deployEvent ? deployEvent.deployedAtJst : '未反映',
    controlVerdictLabel,
    controlFindings,
    auditDiffTrail,
    rowHash,
    shortRowHash: rowHash.slice(0, 10)
  };
}

function buildChangeControlLedger({
  projectKey,
  projectName,
  versions = [],
  issues = [],
  orgConfig: rawConfig,
  licenseInfo,
  generatedAt
}) {
  const orgConfig = mergeOrgConfig(rawConfig);
  const timestampIso = normalizeIsoTimestamp(generatedAt) || new Date().toISOString();
  const maxRows = licenseInfo && licenseInfo.maxExportRows ? licenseInfo.maxExportRows : 500;

  const analyzedRows = issues
    .slice(0, maxRows)
    .map((issue) => analyzeIssueChangeControl(issue, orgConfig));

  const deployedRows = analyzedRows.filter((r) => r.deployedAt !== null);
  const compliantCount = analyzedRows.filter((r) => r.controlVerdict === 'COMPLIANT').length;
  const sodViolationCount = analyzedRows.filter((r) =>
    r.controlFindings.some((f) => f.code === 'ITGC-C02')
  ).length;
  const missingApprovalCount = analyzedRows.filter((r) =>
    r.controlFindings.some((f) => f.code === 'ITGC-C01')
  ).length;
  const retroactiveCount = analyzedRows.filter((r) =>
    r.controlFindings.some((f) => f.code === 'ITGC-C03' || f.code === 'ITGC-C03-EMG')
  ).length;

  const complianceDenominator = deployedRows.length || analyzedRows.length || 1;
  const effectiveCompliant = deployedRows.filter(
    (r) => r.controlVerdict === 'COMPLIANT' || r.controlVerdict === 'CONDITIONAL_EMERGENCY'
  ).length;
  const complianceRatePct = Math.round((effectiveCompliant / complianceDenominator) * 1000) / 10;

  const canonicalPayload = {
    schemaVersion: 'JSOX-ITGC-LEDGER-1.0',
    ledgerType: 'CHANGE_CONTROL',
    companyName: orgConfig.companyName,
    fiscalPeriod: orgConfig.fiscalPeriod,
    projectKey: String(projectKey || 'UNKNOWN'),
    projectName: String(projectName || projectKey || 'Unknown Project'),
    generatedAt: timestampIso,
    rowDigests: analyzedRows.map((r) => ({
      issueKey: r.issueKey,
      rowHash: r.rowHash,
      controlVerdict: r.controlVerdict
    }))
  };

  const auditHash = sha256Hex(canonicalPayload);

  return {
    schemaVersion: 'JSOX-ITGC-LEDGER-1.0',
    ledgerType: 'CHANGE_CONTROL',
    documentNo: `${orgConfig.documentNumberPrefix}-${projectKey}`,
    generatedAt: timestampIso,
    generatedAtJst: formatJstDisplay(timestampIso),
    projectKey: String(projectKey || ''),
    projectName: String(projectName || ''),
    orgConfig,
    licenseInfo,
    versions: versions.map((v) => ({
      id: String(v.id || v.name || ''),
      name: String(v.name || ''),
      released: Boolean(v.released),
      releaseDate: v.releaseDate || null
    })),
    metrics: {
      totalTickets: analyzedRows.length,
      deployedCount: deployedRows.length,
      compliantCount,
      sodViolationCount,
      missingApprovalCount,
      retroactiveCount,
      complianceRatePct
    },
    rows: analyzedRows,
    canonicalPayload,
    auditHash
  };
}

function buildAccessReviewLedger({
  projectKey,
  projectName,
  roleDetails = [],
  usersMap = {},
  lastActivityByAccount = {},
  reviewDecisions = {},
  orgConfig: rawConfig,
  licenseInfo,
  generatedAt
}) {
  const orgConfig = mergeOrgConfig(rawConfig);
  const timestampIso = normalizeIsoTimestamp(generatedAt) || new Date().toISOString();
  const refNowMs = new Date(timestampIso).getTime();

  const aggregatedByAccount = new Map();

  for (const role of roleDetails) {
    const roleName = String(role.name || 'Role');
    const actors = Array.isArray(role.actors) ? role.actors : [];

    for (const actor of actors) {
      const actorUser = actor.actorUser || {};
      const accountId =
        actorUser.accountId || actor.accountId || `group:${actor.name || actor.displayName || 'unknown'}`;
      const userProfile = usersMap[accountId] || {};

      if (!aggregatedByAccount.has(accountId)) {
        const displayName =
          userProfile.displayName || actor.displayName || actor.name || '未登録アカウント';
        const accountTypeLabel =
          actor.type === 'atlassian-group-role-actor'
            ? 'グループ割当'
            : userProfile.accountType === 'app'
              ? 'サービスアカウント（App）'
              : matchesAnyCI(displayName, ['委託', 'partner', 'vendor', 'ext', '外部'])
                ? '業務委託・外部パートナー'
                : '正社員・内部要員';

        aggregatedByAccount.set(accountId, {
          accountId,
          displayName,
          accountTypeLabel,
          active: userProfile.active !== undefined ? Boolean(userProfile.active) : true,
          roles: [],
          lastActiveAt: lastActivityByAccount[accountId] || userProfile.lastActiveAt || null
        });
      }

      const entry = aggregatedByAccount.get(accountId);
      if (!entry.roles.includes(roleName)) {
        entry.roles.push(roleName);
      }
    }
  }

  const rows = [];
  for (const entry of aggregatedByAccount.values()) {
    entry.roles.sort();
    const isPrivileged = entry.roles.some((r) => matchesAnyCI(r, orgConfig.privilegedRolePatterns));
    const hasApproverRole = entry.roles.some((r) => matchesAnyCI(r, orgConfig.approverRolePatterns));
    const hasDeveloperRole = entry.roles.some((r) => matchesAnyCI(r, orgConfig.developerRolePatterns));
    const hasSodConflict = (isPrivileged || hasApproverRole) && hasDeveloperRole;

    let inactiveDays = null;
    if (entry.lastActiveAt) {
      const diffMs = refNowMs - new Date(entry.lastActiveAt).getTime();
      inactiveDays = Math.max(0, Math.floor(diffMs / (1000 * 60 * 60 * 24)));
    }

    const isDormant =
      inactiveDays !== null && inactiveDays >= Number(orgConfig.dormantThresholdDays || 90);

    let riskLevel = 'LOW';
    let auditFinding = '適正（継続利用妥当）';
    let recommendedDecision = '継続承認';

    if (!entry.active) {
      riskLevel = 'CRITICAL';
      auditFinding = '不備：無効化済（退職・契約終了）アカウントの権限残存 [ISMS-5.18]';
      recommendedDecision = '即時剥奪手配済';
    } else if (hasSodConflict && isDormant) {
      riskLevel = 'HIGH';
      auditFinding = `要改善：長期未稼働（${inactiveDays}日）かつ開発・承認権限兼務`;
      recommendedDecision = 'ロール縮小・権限剥奪';
    } else if (isDormant) {
      riskLevel = 'MEDIUM';
      auditFinding = `要確認：${inactiveDays}日間アクティビティなし（休眠ID棚卸し対象）`;
      recommendedDecision = '利用要否確認・停止';
    } else if (hasSodConflict) {
      riskLevel = 'MEDIUM';
      auditFinding = '留意：開発ロールと承認・管理ロールの兼務（職務分掌上の牽制確認要）';
      recommendedDecision = '分掌統制付き継続';
    } else if (isPrivileged) {
      riskLevel = 'LOW';
      auditFinding = '特権ID（四半期棚卸し重点確認対象・稼働正常）';
      recommendedDecision = '特権継続承認';
    }

    const finalDecision = reviewDecisions[entry.accountId] || recommendedDecision;

    const rowCore = {
      accountId: entry.accountId,
      displayName: entry.displayName,
      accountTypeLabel: entry.accountTypeLabel,
      active: entry.active,
      roles: entry.roles,
      isPrivileged,
      hasSodConflict,
      lastActiveAt: normalizeIsoTimestamp(entry.lastActiveAt),
      inactiveDays,
      riskLevel,
      finalDecision
    };

    const rowHash = sha256Hex(rowCore);
    rows.push({
      ...rowCore,
      lastActiveJst: entry.lastActiveAt ? formatJstDisplay(entry.lastActiveAt) : '履歴なし',
      auditFinding,
      recommendedDecision,
      rowHash,
      shortRowHash: rowHash.slice(0, 10)
    });
  }

  rows.sort((a, b) => {
    const rank = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
    return (rank[a.riskLevel] ?? 4) - (rank[b.riskLevel] ?? 4) || a.displayName.localeCompare(b.displayName, 'ja');
  });

  const canonicalPayload = {
    schemaVersion: 'ISMS-ACCESS-LEDGER-1.0',
    ledgerType: 'ACCESS_REVIEW',
    companyName: orgConfig.companyName,
    fiscalPeriod: orgConfig.fiscalPeriod,
    projectKey: String(projectKey || 'UNKNOWN'),
    projectName: String(projectName || projectKey || 'Unknown Project'),
    generatedAt: timestampIso,
    rowDigests: rows.map((r) => ({
      accountId: r.accountId,
      roles: r.roles,
      finalDecision: r.finalDecision,
      rowHash: r.rowHash
    }))
  };

  const auditHash = sha256Hex(canonicalPayload);

  return {
    schemaVersion: 'ISMS-ACCESS-LEDGER-1.0',
    ledgerType: 'ACCESS_REVIEW',
    documentNo: `ISMS-ACC-2026-${projectKey}`,
    generatedAt: timestampIso,
    generatedAtJst: formatJstDisplay(timestampIso),
    projectKey: String(projectKey || ''),
    projectName: String(projectName || ''),
    orgConfig,
    licenseInfo,
    metrics: {
      totalAccounts: rows.length,
      privilegedCount: rows.filter((r) => r.isPrivileged).length,
      inactiveRemnantCount: rows.filter((r) => !r.active).length,
      dormantCount: rows.filter((r) => r.inactiveDays !== null && r.inactiveDays >= orgConfig.dormantThresholdDays).length,
      sodConflictCount: rows.filter((r) => r.hasSodConflict).length
    },
    rows,
    canonicalPayload,
    auditHash
  };
}

function verifyCanonicalLedgerDigest(canonicalPayload, expectedHash) {
  if (!canonicalPayload || typeof canonicalPayload !== 'object') {
    return {
      valid: false,
      computedHash: null,
      expectedHash: String(expectedHash || ''),
      reason: '検証対象のペイロード形式が不正です。'
    };
  }
  const computedHash = sha256Hex(canonicalPayload);
  const normalizedExpected = String(expectedHash || '').trim().toLowerCase();
  const valid = computedHash === normalizedExpected;
  return {
    valid,
    computedHash,
    expectedHash: normalizedExpected,
    reason: valid
      ? 'SHA-256 監査ハッシュが完全一致しました。出力後のデータ改ざん・欠損は認められません。'
      : 'SHA-256 ハッシュ不一致を検知しました。証跡データが変更または破損している可能性があります。'
  };
}

module.exports = {
  DEFAULT_ORG_CONFIG,
  canonicalStringify,
  sha256Hex,
  normalizeIsoTimestamp,
  formatJstDisplay,
  evaluateLicense,
  mergeOrgConfig,
  analyzeIssueChangeControl,
  buildChangeControlLedger,
  buildAccessReviewLedger,
  verifyCanonicalLedgerDigest
};
