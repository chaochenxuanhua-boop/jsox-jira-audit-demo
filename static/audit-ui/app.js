(function () {
  'use strict';

  /* =========================================================================
     1. RFC 6234 Deterministic UTF-8 SHA-256 & Canonical JSON Serializer
     Works identically across Forge iframe, HTTPS, localhost, and file://
     ========================================================================= */
  const SHA256_K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ]);

  function rightRotate(value, amount) {
    return (value >>> amount) | (value << (32 - amount));
  }

  function utf8Bytes(str) {
    if (typeof TextEncoder !== 'undefined') {
      return new TextEncoder().encode(str);
    }
    const encoded = unescape(encodeURIComponent(str));
    const arr = new Uint8Array(encoded.length);
    for (let i = 0; i < encoded.length; i += 1) {
      arr[i] = encoded.charCodeAt(i);
    }
    return arr;
  }

  function sha256HexSync(rawInput) {
    const str = typeof rawInput === 'string' ? rawInput : canonicalStringify(rawInput);
    const msg = utf8Bytes(str);
    const bitLenHi = Math.floor((msg.length * 8) / 0x100000000);
    const bitLenLo = (msg.length * 8) >>> 0;

    const padLen = ((msg.length + 9 + 63) >> 6) << 6;
    const padded = new Uint8Array(padLen);
    padded.set(msg, 0);
    padded[msg.length] = 0x80;

    const view = new DataView(padded.buffer);
    view.setUint32(padLen - 8, bitLenHi, false);
    view.setUint32(padLen - 4, bitLenLo, false);

    let h0 = 0x6a09e667;
    let h1 = 0xbb67ae85;
    let h2 = 0x3c6ef372;
    let h3 = 0xa54ff53a;
    let h4 = 0x510e527f;
    let h5 = 0x9b05688c;
    let h6 = 0x1f83d9ab;
    let h7 = 0x5be0cd19;

    const w = new Uint32Array(64);

    for (let offset = 0; offset < padLen; offset += 64) {
      for (let i = 0; i < 16; i += 1) {
        w[i] = view.getUint32(offset + i * 4, false);
      }
      for (let i = 16; i < 64; i += 1) {
        const s0 = rightRotate(w[i - 15], 7) ^ rightRotate(w[i - 15], 18) ^ (w[i - 15] >>> 3);
        const s1 = rightRotate(w[i - 2], 17) ^ rightRotate(w[i - 2], 19) ^ (w[i - 2] >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
      }

      let a = h0;
      let b = h1;
      let c = h2;
      let d = h3;
      let e = h4;
      let f = h5;
      let g = h6;
      let h = h7;

      for (let i = 0; i < 64; i += 1) {
        const S1 = rightRotate(e, 6) ^ rightRotate(e, 11) ^ rightRotate(e, 25);
        const ch = (e & f) ^ (~e & g);
        const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
        const S0 = rightRotate(a, 2) ^ rightRotate(a, 13) ^ rightRotate(a, 22);
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const temp2 = (S0 + maj) >>> 0;

        h = g;
        g = f;
        f = e;
        e = (d + temp1) >>> 0;
        d = c;
        c = b;
        b = a;
        a = (temp1 + temp2) >>> 0;
      }

      h0 = (h0 + a) >>> 0;
      h1 = (h1 + b) >>> 0;
      h2 = (h2 + c) >>> 0;
      h3 = (h3 + d) >>> 0;
      h4 = (h4 + e) >>> 0;
      h5 = (h5 + f) >>> 0;
      h6 = (h6 + g) >>> 0;
      h7 = (h7 + h) >>> 0;
    }

    return [h0, h1, h2, h3, h4, h5, h6, h7]
      .map((word) => word.toString(16).padStart(8, '0'))
      .join('');
  }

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
      return '[' + value.map((v) => canonicalStringify(v)).join(',') + ']';
    }
    if (typeof value === 'object') {
      const keys = Object.keys(value)
        .filter((k) => value[k] !== undefined)
        .sort();
      return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalStringify(value[k])).join(',') + '}';
    }
    return JSON.stringify(String(value));
  }

  function escapeHtml(raw) {
    return String(raw === null || raw === undefined ? '' : raw)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  /* =========================================================================
     2. Default Config & Offline Embedded Fallback Dataset (for file:// support)
     ========================================================================= */
  const DEFAULT_RULES = {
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
  };

  const EMBEDDED_FALLBACK_DATA = {
    ctaConfig: {
      appName: 'J-SOX 変更管理・ISMS権限棚卸し証跡台帳 for Jira',
      marketplaceListingUrl: 'https://marketplace.atlassian.com/search?query=jsox+audit+ledger',
      waitlistFormUrl: '',
      contactEmail: 'jsox-forge-trial@example.com',
      pricingStandardUsd: 3.5,
      freeUserCap: 10,
      trialDays: 30
    },
    scenarios: {
      'PRJ-PAY': {
        scenarioId: 'PRJ-PAY',
        scenarioLabel: 'シナリオA：東証プライム決済基盤（統制不備・自己承認・退職者残存の検知デモ）',
        projectKey: 'PAY',
        projectName: '基幹決済・加盟店精算基盤（Payment Core）',
        referenceTimestamp: '2026-11-26T03:00:00.000Z',
        orgConfig: {
          companyName: '株式会社スマートクラウド・テクノロジーズ',
          addresseeFirm: '有限責任監査法人トーマツ 御中',
          fiscalPeriod: '2026年4月1日 〜 2027年3月31日（第14期 第3四半期監査）',
          systemName: '基幹決済・加盟店精算システム（Jira Cloud 変更管理統制基盤）',
          documentNumberPrefix: 'ITGC-2026Q3',
          stampTitles: ['内部監査室長', '情報システム部長', '開発責任者', '作成・検証担当'],
          stampPreviewNames: ['佐々木 隆', '鈴木 美咲', '渡辺 剛', '中村 彩'],
          dormantThresholdDays: 90
        },
        versions: [
          { id: '101', name: 'v2026.10.1', released: true, releaseDate: '2026-10-15' },
          { id: '102', name: 'v2026.11.0', released: true, releaseDate: '2026-11-12' },
          { id: '103', name: 'v2026.11.2-hotfix', released: true, releaseDate: '2026-11-19' }
        ],
        issues: [
          {
            key: 'PAY-1401',
            fields: {
              summary: '適格請求書（インボイス）返還インボイス消費税端数処理ロジック改修',
              issuetype: { name: '変更要求（通常）' },
              status: { name: '本番反映済' },
              created: '2026-10-04T01:20:00.000Z',
              updated: '2026-10-15T11:35:00.000Z',
              resolutiondate: '2026-10-15T11:35:00.000Z',
              reporter: { accountId: 'emp-sato-01', displayName: '佐藤 健太（決済開発G）' },
              assignee: { accountId: 'emp-sato-01', displayName: '佐藤 健太（決済開発G）' },
              fixVersions: [{ id: '101', name: 'v2026.10.1', released: true, releaseDate: '2026-10-15' }],
              labels: ['billing', 'jsox-scope']
            },
            changelog: {
              histories: [
                {
                  created: '2026-10-14T02:45:00.000Z',
                  author: { accountId: 'emp-suzuki-02', displayName: '鈴木 美咲（情報システム部長）' },
                  items: [{ field: 'status', fromString: '変更承認待ち', toString: '本番リリース承認済' }]
                },
                {
                  created: '2026-10-15T11:35:00.000Z',
                  author: { accountId: 'emp-takahashi-04', displayName: '高橋 誠（SRE本番運用G）' },
                  items: [{ field: 'status', fromString: '本番リリース承認済', toString: '本番反映済' }]
                }
              ]
            }
          },
          {
            key: 'PAY-1408',
            fields: {
              summary: '加盟店精算サイクル別手数料テーブル計算マスタ更新ロジック修正',
              issuetype: { name: '変更要求（通常）' },
              status: { name: '本番反映済' },
              created: '2026-11-02T02:10:00.000Z',
              updated: '2026-11-12T12:10:00.000Z',
              resolutiondate: '2026-11-12T12:10:00.000Z',
              reporter: { accountId: 'emp-yamada-03', displayName: '山田 翔太（決済開発Gリーダー）' },
              assignee: { accountId: 'emp-yamada-03', displayName: '山田 翔太（決済開発Gリーダー）' },
              fixVersions: [{ id: '102', name: 'v2026.11.0', released: true, releaseDate: '2026-11-12' }],
              labels: ['fee-calc']
            },
            changelog: {
              histories: [
                {
                  created: '2026-11-11T08:50:00.000Z',
                  author: { accountId: 'emp-yamada-03', displayName: '山田 翔太（決済開発Gリーダー）' },
                  items: [{ field: 'status', fromString: '変更承認待ち', toString: '本番リリース承認済' }]
                },
                {
                  created: '2026-11-12T12:10:00.000Z',
                  author: { accountId: 'emp-takahashi-04', displayName: '高橋 誠（SRE本番運用G）' },
                  items: [{ field: 'status', fromString: '本番リリース承認済', toString: '本番反映済' }]
                }
              ]
            }
          },
          {
            key: 'PAY-1415',
            fields: {
              summary: '【緊急障害対応】深夜決済ピーク時のDBコネクションプール枯渇回避Hotfix適用',
              issuetype: { name: '緊急変更（Hotfix）' },
              status: { name: '本番反映済' },
              created: '2026-11-18T16:10:00.000Z',
              updated: '2026-11-19T00:30:00.000Z',
              resolutiondate: '2026-11-18T17:15:00.000Z',
              reporter: { accountId: 'emp-takahashi-04', displayName: '高橋 誠（SRE本番運用G）' },
              assignee: { accountId: 'emp-kobayashi-06', displayName: '小林 亮介（精算基盤G）' },
              fixVersions: [{ id: '103', name: 'v2026.11.2-hotfix', released: true, releaseDate: '2026-11-19' }],
              labels: ['emergency', 'hotfix']
            },
            changelog: {
              histories: [
                {
                  created: '2026-11-18T17:15:00.000Z',
                  author: { accountId: 'emp-takahashi-04', displayName: '高橋 誠（SRE本番運用G）' },
                  items: [{ field: 'status', fromString: '緊急修正中', toString: '本番反映済' }]
                },
                {
                  created: '2026-11-19T00:30:00.000Z',
                  author: { accountId: 'emp-suzuki-02', displayName: '鈴木 美咲（情報システム部長）' },
                  items: [{ field: 'Approvals', fromString: '事後承認待ち', toString: 'CAB緊急事後承認済' }]
                }
              ]
            }
          },
          {
            key: 'PAY-1422',
            fields: {
              summary: '決済結果通知Webhook再送ワーカーの指数バックオフ環境変数変更',
              issuetype: { name: '構成変更' },
              status: { name: '本番反映済' },
              created: '2026-11-19T03:10:00.000Z',
              updated: '2026-11-19T09:50:00.000Z',
              resolutiondate: '2026-11-19T09:50:00.000Z',
              reporter: { accountId: 'emp-kobayashi-06', displayName: '小林 亮介（精算基盤G）' },
              assignee: { accountId: 'emp-kobayashi-06', displayName: '小林 亮介（精算基盤G）' },
              fixVersions: [{ id: '103', name: 'v2026.11.2-hotfix', released: true, releaseDate: '2026-11-19' }],
              labels: ['config-change']
            },
            changelog: {
              histories: [
                {
                  created: '2026-11-19T09:50:00.000Z',
                  author: { accountId: 'emp-kobayashi-06', displayName: '小林 亮介（精算基盤G）' },
                  items: [{ field: 'status', fromString: '作業中', toString: '本番反映済' }]
                }
              ]
            }
          }
        ],
        accessReview: {
          roleDetails: [
            {
              id: '10001',
              name: 'Administrators（システム特権管理者）',
              actors: [{ accountId: 'emp-suzuki-02', displayName: '鈴木 美咲（情報システム部長）' }]
            },
            {
              id: '10002',
              name: 'Release Approvers（CAB変更承認者）',
              actors: [
                { accountId: 'emp-suzuki-02', displayName: '鈴木 美咲（情報システム部長）' },
                { accountId: 'emp-yamada-03', displayName: '山田 翔太（決済開発Gリーダー）' }
              ]
            },
            {
              id: '10003',
              name: 'Developers（開発・実装担当者）',
              actors: [
                { accountId: 'emp-sato-01', displayName: '佐藤 健太（決済開発G）' },
                { accountId: 'emp-yamada-03', displayName: '山田 翔太（決済開発Gリーダー）' },
                { accountId: 'emp-ito-05', displayName: '伊藤 裕子（旧決済モジュール担当）' },
                { accountId: 'ext-kato-09', displayName: '加藤 拓也（業務委託・契約満了）' }
              ]
            }
          ],
          usersMap: {
            'emp-sato-01': { displayName: '佐藤 健太（決済開発G）', active: true, accountType: 'atlassian', lastActiveAt: '2026-11-25T09:10:00.000Z' },
            'emp-suzuki-02': { displayName: '鈴木 美咲（情報システム部長）', active: true, accountType: 'atlassian', lastActiveAt: '2026-11-25T08:15:00.000Z' },
            'emp-yamada-03': { displayName: '山田 翔太（決済開発Gリーダー）', active: true, accountType: 'atlassian', lastActiveAt: '2026-11-22T06:40:00.000Z' },
            'emp-ito-05': { displayName: '伊藤 裕子（旧決済モジュール担当）', active: true, accountType: 'atlassian', lastActiveAt: '2026-07-18T04:00:00.000Z' },
            'ext-kato-09': { displayName: '加藤 拓也（業務委託・9月末契約満了）', active: false, accountType: 'atlassian', lastActiveAt: '2026-09-29T09:00:00.000Z' }
          }
        }
      },
      'CRM-CORE': {
        scenarioId: 'CRM-CORE',
        scenarioLabel: 'シナリオB：IPO準備（N-2期）企業・是正完了クリーン提出モデル（不備0件）',
        projectKey: 'CRM',
        projectName: '顧客契約・売上計上連動基盤（CRM Revenue Core）',
        referenceTimestamp: '2026-11-26T03:00:00.000Z',
        orgConfig: {
          companyName: '株式会社ネクストワークス',
          addresseeFirm: '有限責任 あずさ監査法人 御中',
          fiscalPeriod: '2026年1月1日 〜 2026年12月31日（第8期 内部統制評価）',
          systemName: 'サブスクリプション契約・売上計上連携基盤（CRM-CORE）',
          documentNumberPrefix: 'JSOX-CRM-2026',
          stampTitles: ['常勤監査役', 'コーポレートIT部長', 'VPoE（開発統括）', '内部統制担当'],
          stampPreviewNames: ['松本 憲一', '井上 真理', '木村 大輔', '斉藤 遥'],
          dormantThresholdDays: 90
        },
        versions: [{ id: '201', name: 'v4.8.0', released: true, releaseDate: '2026-10-28' }],
        issues: [
          {
            key: 'CRM-801',
            fields: {
              summary: '年額プラン途中解約時の前受収益日割戻し計算ロジック変更',
              issuetype: { name: '変更要求（通常）' },
              status: { name: '本番反映済' },
              created: '2026-10-12T02:00:00.000Z',
              updated: '2026-10-28T10:15:00.000Z',
              resolutiondate: '2026-10-28T10:15:00.000Z',
              reporter: { accountId: 'nw-dev-01', displayName: '森田 陽平（収益基盤エンジニア）' },
              assignee: { accountId: 'nw-dev-01', displayName: '森田 陽平（収益基盤エンジニア）' },
              fixVersions: [{ id: '201', name: 'v4.8.0', released: true, releaseDate: '2026-10-28' }],
              labels: ['revenue-recognition']
            },
            changelog: {
              histories: [
                {
                  created: '2026-10-27T05:30:00.000Z',
                  author: { accountId: 'nw-mgr-02', displayName: '木村 大輔（VPoE）' },
                  items: [{ field: 'status', fromString: '変更承認待ち', toString: '本番リリース承認済' }]
                },
                {
                  created: '2026-10-28T10:15:00.000Z',
                  author: { accountId: 'nw-sre-03', displayName: '藤井 健太郎（インフラ統制担当）' },
                  items: [{ field: 'status', fromString: '本番リリース承認済', toString: '本番反映済' }]
                }
              ]
            }
          }
        ],
        accessReview: {
          roleDetails: [
            {
              id: '20001',
              name: 'Administrators（特権管理者）',
              actors: [{ accountId: 'nw-it-05', displayName: '井上 真理（コーポレートIT部長）' }]
            },
            {
              id: '20002',
              name: 'Release Approvers（変更承認責任者）',
              actors: [{ accountId: 'nw-mgr-02', displayName: '木村 大輔（VPoE）' }]
            },
            {
              id: '20003',
              name: 'Developers（開発専任）',
              actors: [{ accountId: 'nw-dev-01', displayName: '森田 陽平（収益基盤エンジニア）' }]
            }
          ],
          usersMap: {
            'nw-dev-01': { displayName: '森田 陽平（収益基盤エンジニア）', active: true, accountType: 'atlassian', lastActiveAt: '2026-11-24T08:00:00.000Z' },
            'nw-mgr-02': { displayName: '木村 大輔（VPoE）', active: true, accountType: 'atlassian', lastActiveAt: '2026-11-25T04:20:00.000Z' },
            'nw-it-05': { displayName: '井上 真理（コーポレートIT部長）', active: true, accountType: 'atlassian', lastActiveAt: '2026-11-25T06:50:00.000Z' }
          }
        }
      }
    }
  };

  /* =========================================================================
     3. Browser J-SOX / ISMS Audit Engine (Mirrors src/auditEngine.js)
     ========================================================================= */
  function normalizeIsoTimestamp(rawTs) {
    if (!rawTs) {
      return null;
    }
    const d = new Date(rawTs);
    return Number.isNaN(d.getTime()) ? String(rawTs) : d.toISOString();
  }

  function formatJstDisplay(rawTs) {
    if (!rawTs) {
      return '未記録';
    }
    const d = new Date(rawTs);
    if (Number.isNaN(d.getTime())) {
      return String(rawTs);
    }
    const jst = new Date(d.getTime() + 9 * 3600 * 1000);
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

  function analyzeIssueLocal(issue, orgConfig) {
    const cfg = { ...DEFAULT_RULES, ...(orgConfig || {}) };
    const fields = issue.fields || {};
    const histories =
      issue.changelog && Array.isArray(issue.changelog.histories)
        ? [...issue.changelog.histories].sort(
            (a, b) => new Date(a.created || 0).getTime() - new Date(b.created || 0).getTime()
          )
        : [];

    const reqUser = fields.reporter || fields.creator || {};
    const devUser = fields.assignee || reqUser || {};
    const requester = {
      accountId: reqUser.accountId || 'unknown-requester',
      displayName: reqUser.displayName || '未設定（起票者）'
    };
    const developer = {
      accountId: devUser.accountId || requester.accountId,
      displayName: devUser.displayName || requester.displayName
    };

    const fixVersions = Array.isArray(fields.fixVersions) ? fields.fixVersions : [];
    const primaryVersion = fixVersions.length > 0 ? String(fixVersions[0].name || '未割当') : '未割当リリース';
    const labels = Array.isArray(fields.labels) ? fields.labels.map(String) : [];
    const summary = String(fields.summary || '');
    const issueType = (fields.issuetype && fields.issuetype.name) || '変更要求';
    const currentStatus = (fields.status && fields.status.name) || '不明';

    const isEmergencyChange =
      matchesAnyCI(summary, cfg.emergencyKeywords) ||
      matchesAnyCI(primaryVersion, cfg.emergencyKeywords) ||
      labels.some((lbl) => matchesAnyCI(lbl, cfg.emergencyKeywords));

    const auditDiffTrail = [];
    let approvalEvent = null;
    let deployEvent = null;

    for (const h of histories) {
      const author = h.author || {};
      const eventTimeIso = normalizeIsoTimestamp(h.created);
      const items = Array.isArray(h.items) ? h.items : [];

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

        const isStatus = fieldName.toLowerCase() === 'status' || fieldName === 'ステータス';
        const isApprovalField = fieldName.toLowerCase().includes('approval') || fieldName.includes('承認');

        if (
          (isStatus && cfg.approvedStatuses.some((s) => s.toLowerCase() === toStr.toLowerCase())) ||
          (isApprovalField && matchesAnyCI(toStr, ['approved', '承認']))
        ) {
          approvalEvent = {
            approverAccountId: author.accountId || 'unknown-approver',
            approverName: author.displayName || '不明承認者',
            approvedAt: eventTimeIso,
            approvedAtJst: formatJstDisplay(eventTimeIso),
            transitionDiff: `[${fromStr || '未設定'}] → [${toStr}]`
          };
        }

        if (isStatus && cfg.deployedStatuses.some((s) => s.toLowerCase() === toStr.toLowerCase())) {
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

    if (!deployEvent && cfg.deployedStatuses.some((s) => s.toLowerCase() === currentStatus.toLowerCase())) {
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
          message: '本番リリース後に事後承認が記録されています。緊急変更申請書・障害報告書との突合を実施してください。'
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

    const rowHash = sha256HexSync(rowCore);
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

  function buildChangeLedgerLocal(scenario, orgConfig, versionFilter) {
    const timestampIso = normalizeIsoTimestamp(scenario.referenceTimestamp) || new Date().toISOString();
    const filteredIssues = (scenario.issues || []).filter((iss) => {
      if (!versionFilter || versionFilter === 'ALL') {
        return true;
      }
      const fvs = (iss.fields && iss.fields.fixVersions) || [];
      return fvs.some((v) => v.name === versionFilter);
    });

    const rows = filteredIssues.map((iss) => analyzeIssueLocal(iss, orgConfig));
    const deployedRows = rows.filter((r) => r.deployedAt !== null);
    const sodViolationCount = rows.filter((r) => r.controlFindings.some((f) => f.code === 'ITGC-C02')).length;
    const missingApprovalCount = rows.filter((r) => r.controlFindings.some((f) => f.code === 'ITGC-C01')).length;
    const retroactiveCount = rows.filter((r) =>
      r.controlFindings.some((f) => f.code === 'ITGC-C03' || f.code === 'ITGC-C03-EMG')
    ).length;

    const denom = deployedRows.length || rows.length || 1;
    const effectiveCompliant = deployedRows.filter(
      (r) => r.controlVerdict === 'COMPLIANT' || r.controlVerdict === 'CONDITIONAL_EMERGENCY'
    ).length;
    const complianceRatePct = Math.round((effectiveCompliant / denom) * 1000) / 10;

    const canonicalPayload = {
      schemaVersion: 'JSOX-ITGC-LEDGER-1.0',
      ledgerType: 'CHANGE_CONTROL',
      companyName: orgConfig.companyName,
      fiscalPeriod: orgConfig.fiscalPeriod,
      projectKey: scenario.projectKey,
      projectName: scenario.projectName,
      generatedAt: timestampIso,
      rowDigests: rows.map((r) => ({
        issueKey: r.issueKey,
        rowHash: r.rowHash,
        controlVerdict: r.controlVerdict
      }))
    };

    return {
      documentNo: `${orgConfig.documentNumberPrefix || 'ITGC-2026'}-${scenario.projectKey}`,
      generatedAt: timestampIso,
      generatedAtJst: formatJstDisplay(timestampIso),
      projectKey: scenario.projectKey,
      projectName: scenario.projectName,
      versions: scenario.versions || [],
      metrics: {
        totalTickets: rows.length,
        deployedCount: deployedRows.length,
        sodViolationCount,
        missingApprovalCount,
        retroactiveCount,
        complianceRatePct
      },
      rows,
      canonicalPayload,
      auditHash: sha256HexSync(canonicalPayload)
    };
  }

  function buildAccessLedgerLocal(scenario, orgConfig, reviewDecisions) {
    const cfg = { ...DEFAULT_RULES, ...(orgConfig || {}) };
    const timestampIso = normalizeIsoTimestamp(scenario.referenceTimestamp) || new Date().toISOString();
    const refNowMs = new Date(timestampIso).getTime();
    const accessData = scenario.accessReview || { roleDetails: [], usersMap: {} };
    const usersMap = accessData.usersMap || {};

    const byAccount = new Map();
    for (const role of accessData.roleDetails || []) {
      const roleName = String(role.name || 'Role');
      for (const actor of role.actors || []) {
        const accountId = actor.accountId || 'unknown';
        const prof = usersMap[accountId] || {};
        if (!byAccount.has(accountId)) {
          const disp = prof.displayName || actor.displayName || accountId;
          const accType =
            prof.accountType === 'app'
              ? 'サービスアカウント（App）'
              : matchesAnyCI(disp, ['委託', 'partner', 'ext', '外部'])
                ? '業務委託・外部パートナー'
                : '正社員・内部要員';
          byAccount.set(accountId, {
            accountId,
            displayName: disp,
            accountTypeLabel: accType,
            active: prof.active !== undefined ? Boolean(prof.active) : true,
            roles: [],
            lastActiveAt: prof.lastActiveAt || null
          });
        }
        const entry = byAccount.get(accountId);
        if (!entry.roles.includes(roleName)) {
          entry.roles.push(roleName);
        }
      }
    }

    const rows = [];
    for (const entry of byAccount.values()) {
      entry.roles.sort();
      const isPrivileged = entry.roles.some((r) => matchesAnyCI(r, cfg.privilegedRolePatterns));
      const hasApprover = entry.roles.some((r) => matchesAnyCI(r, cfg.approverRolePatterns));
      const hasDeveloper = entry.roles.some((r) => matchesAnyCI(r, cfg.developerRolePatterns));
      const hasSodConflict = (isPrivileged || hasApprover) && hasDeveloper;

      let inactiveDays = null;
      if (entry.lastActiveAt) {
        inactiveDays = Math.max(0, Math.floor((refNowMs - new Date(entry.lastActiveAt).getTime()) / 86400000));
      }
      const isDormant = inactiveDays !== null && inactiveDays >= Number(cfg.dormantThresholdDays || 90);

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
        auditFinding = '留意：開発ロールと承認・管理ロールの兼務（自己承認リスク確認要）';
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
      const rowHash = sha256HexSync(rowCore);
      rows.push({
        ...rowCore,
        lastActiveJst: entry.lastActiveAt ? formatJstDisplay(entry.lastActiveAt) : '履歴なし',
        auditFinding,
        recommendedDecision,
        rowHash,
        shortRowHash: rowHash.slice(0, 10)
      });
    }

    const rank = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
    rows.sort((a, b) => (rank[a.riskLevel] ?? 4) - (rank[b.riskLevel] ?? 4));

    const canonicalPayload = {
      schemaVersion: 'ISMS-ACCESS-LEDGER-1.0',
      ledgerType: 'ACCESS_REVIEW',
      companyName: orgConfig.companyName,
      fiscalPeriod: orgConfig.fiscalPeriod,
      projectKey: scenario.projectKey,
      projectName: scenario.projectName,
      generatedAt: timestampIso,
      rowDigests: rows.map((r) => ({
        accountId: r.accountId,
        roles: r.roles,
        finalDecision: r.finalDecision,
        rowHash: r.rowHash
      }))
    };

    return {
      documentNo: `ISMS-ACC-2026-${scenario.projectKey}`,
      generatedAt: timestampIso,
      generatedAtJst: formatJstDisplay(timestampIso),
      projectKey: scenario.projectKey,
      projectName: scenario.projectName,
      metrics: {
        totalAccounts: rows.length,
        privilegedCount: rows.filter((r) => r.isPrivileged).length,
        inactiveRemnantCount: rows.filter((r) => !r.active).length,
        dormantCount: rows.filter((r) => r.inactiveDays !== null && r.inactiveDays >= 90).length,
        sodConflictCount: rows.filter((r) => r.hasSodConflict).length
      },
      rows,
      canonicalPayload,
      auditHash: sha256HexSync(canonicalPayload)
    };
  }

  /* =========================================================================
     4. RFC-4180 Jira CSV & REST JSON Importer (100% Browser Local)
     ========================================================================= */
  function parseCsvRows(csvText) {
    const cleaned = csvText.replace(/^\uFEFF/, '');
    const rows = [];
    let currentRow = [];
    let currentCell = '';
    let inQuotes = false;

    for (let i = 0; i < cleaned.length; i += 1) {
      const ch = cleaned[i];
      const next = cleaned[i + 1];

      if (inQuotes) {
        if (ch === '"' && next === '"') {
          currentCell += '"';
          i += 1;
        } else if (ch === '"') {
          inQuotes = false;
        } else {
          currentCell += ch;
        }
      } else if (ch === '"') {
        inQuotes = true;
      } else if (ch === ',') {
        currentRow.push(currentCell.trim());
        currentCell = '';
      } else if (ch === '\r' && next === '\n') {
        currentRow.push(currentCell.trim());
        if (currentRow.some((c) => c.length > 0)) {
          rows.push(currentRow);
        }
        currentRow = [];
        currentCell = '';
        i += 1;
      } else if (ch === '\n' || ch === '\r') {
        currentRow.push(currentCell.trim());
        if (currentRow.some((c) => c.length > 0)) {
          rows.push(currentRow);
        }
        currentRow = [];
        currentCell = '';
      } else {
        currentCell += ch;
      }
    }

    currentRow.push(currentCell.trim());
    if (currentRow.some((c) => c.length > 0)) {
      rows.push(currentRow);
    }
    return rows;
  }

  function convertCsvToScenario(csvText, fileName) {
    const matrix = parseCsvRows(csvText);
    if (matrix.length < 2) {
      throw new Error('CSVにヘッダー行およびデータ行が含まれていません。');
    }
    const headers = matrix[0].map((h) => h.toLowerCase());
    const findCol = (candidates) =>
      headers.findIndex((h) => candidates.some((cand) => h.includes(cand.toLowerCase())));

    const idxKey = findCol(['issue key', '課題キー', 'key', '管理番号']);
    const idxSummary = findCol(['summary', '要約', '件名', '概要']);
    const idxType = findCol(['issue type', '課題タイプ', '種別']);
    const idxStatus = findCol(['status', 'ステータス']);
    const idxReporter = findCol(['reporter', '報告者', '起票者']);
    const idxAssignee = findCol(['assignee', '担当者', '開発者']);
    const idxApprover = findCol(['approver', '承認者']);
    const idxApprovedAt = findCol(['approved', '承認日時', '承認日']);
    const idxCreated = findCol(['created', '作成日', '起票日']);
    const idxResolved = findCol(['resolved', 'updated', '解決日', '更新日', 'リリース日']);
    const idxVersion = findCol(['fix version', '修正バージョン', 'version', 'リリース']);

    const versionSet = new Set();
    const usersMap = {};
    const developersMap = new Map();
    const approversMap = new Map();
    const issues = [];

    const slugId = (name) =>
      'csv-' +
      Array.from(utf8Bytes(name))
        .slice(0, 12)
        .map((b) => b.toString(16))
        .join('');

    for (let r = 1; r < matrix.length; r += 1) {
      const cols = matrix[r];
      const key = (idxKey >= 0 && cols[idxKey]) || `IMP-${100 + r}`;
      const summary = (idxSummary >= 0 && cols[idxSummary]) || 'インポート変更案件';
      const issueType = (idxType >= 0 && cols[idxType]) || '変更要求';
      const status = (idxStatus >= 0 && cols[idxStatus]) || '本番反映済';
      const reporterName = (idxReporter >= 0 && cols[idxReporter]) || 'CSV起票担当';
      const assigneeName = (idxAssignee >= 0 && cols[idxAssignee]) || reporterName;
      const approverName = idxApprover >= 0 ? cols[idxApprover] : '';
      const createdTs = (idxCreated >= 0 && cols[idxCreated]) || '2026-11-01T01:00:00Z';
      const resolvedTs = (idxResolved >= 0 && cols[idxResolved]) || '2026-11-15T09:00:00Z';
      const approvedTs =
        (idxApprovedAt >= 0 && cols[idxApprovedAt]) ||
        new Date(new Date(resolvedTs).getTime() - 3600 * 1000 * 12).toISOString();
      const verName = (idxVersion >= 0 && cols[idxVersion]) || 'v2026-CSV';

      versionSet.add(verName);

      const repId = slugId(reporterName);
      const devId = slugId(assigneeName);
      usersMap[repId] = { displayName: reporterName, active: true, accountType: 'atlassian', lastActiveAt: resolvedTs };
      usersMap[devId] = { displayName: assigneeName, active: true, accountType: 'atlassian', lastActiveAt: resolvedTs };
      developersMap.set(devId, { accountId: devId, displayName: assigneeName });

      const histories = [];
      if (approverName) {
        const appId = slugId(approverName);
        usersMap[appId] = { displayName: approverName, active: true, accountType: 'atlassian', lastActiveAt: approvedTs };
        approversMap.set(appId, { accountId: appId, displayName: approverName });
        histories.push({
          created: approvedTs,
          author: { accountId: appId, displayName: approverName },
          items: [{ field: 'status', fromString: '変更承認待ち', toString: '本番リリース承認済' }]
        });
      }

      if (matchesAnyCI(status, DEFAULT_RULES.deployedStatuses)) {
        histories.push({
          created: resolvedTs,
          author: { accountId: devId, displayName: assigneeName },
          items: [{ field: 'status', fromString: approverName ? '本番リリース承認済' : '作業中', toString: status }]
        });
      }

      issues.push({
        key,
        fields: {
          summary,
          issuetype: { name: issueType },
          status: { name: status },
          created: createdTs,
          updated: resolvedTs,
          resolutiondate: resolvedTs,
          reporter: { accountId: repId, displayName: reporterName },
          assignee: { accountId: devId, displayName: assigneeName },
          fixVersions: [{ id: verName, name: verName, released: true }],
          labels: []
        },
        changelog: { histories }
      });
    }

    const projPrefix = issues[0] && issues[0].key.includes('-') ? issues[0].key.split('-')[0] : 'CSV';
    return {
      scenarioId: 'CUSTOM-IMPORT',
      scenarioLabel: `ローカルCSV取込データ（${fileName} / ${issues.length}件）`,
      projectKey: projPrefix,
      projectName: `Jira CSV取込プロジェクト (${fileName})`,
      referenceTimestamp: new Date().toISOString(),
      orgConfig: { ...state.orgConfig },
      versions: Array.from(versionSet).map((v, idx) => ({ id: String(idx + 1), name: v, released: true })),
      issues,
      accessReview: {
        roleDetails: [
          { id: 'c1', name: 'Release Approvers（承認者ロール）', actors: Array.from(approversMap.values()) },
          { id: 'c2', name: 'Developers（開発担当者ロール）', actors: Array.from(developersMap.values()) }
        ],
        usersMap
      }
    };
  }

  /* =========================================================================
     5. UI State & Rendering Controller
     ========================================================================= */
  const state = {
    isForgeCloud: false,
    forgeInvoke: null,
    catalog: EMBEDDED_FALLBACK_DATA,
    activeScenarioKey: 'PRJ-PAY',
    customScenario: null,
    versionFilter: 'ALL',
    verdictFilter: 'ALL',
    showDigitalStamps: true,
    orgConfig: { ...EMBEDDED_FALLBACK_DATA.scenarios['PRJ-PAY'].orgConfig },
    reviewDecisions: {},
    currentChangeLedger: null,
    currentAccessLedger: null
  };

  function showToast(message) {
    const banner = document.getElementById('toastBanner');
    if (!banner) {
      return;
    }
    banner.textContent = message;
    banner.classList.remove('hidden');
    clearTimeout(showToast._timer);
    showToast._timer = setTimeout(() => {
      banner.classList.add('hidden');
    }, 3600);
  }

  function detectForgeBridge() {
    if (window.ForgeBridge && typeof window.ForgeBridge.invoke === 'function') {
      return window.ForgeBridge.invoke;
    }
    if (window.__forgeBridge && typeof window.__forgeBridge.invoke === 'function') {
      return window.__forgeBridge.invoke;
    }
    return null;
  }

  function getActiveScenario() {
    if (state.activeScenarioKey === 'CUSTOM-IMPORT' && state.customScenario) {
      return state.customScenario;
    }
    return (
      (state.catalog.scenarios && state.catalog.scenarios[state.activeScenarioKey]) ||
      EMBEDDED_FALLBACK_DATA.scenarios['PRJ-PAY']
    );
  }

  function syncOrgInputsFromState() {
    const cfg = state.orgConfig;
    document.getElementById('cfgAddressee').value = cfg.addresseeFirm || '';
    document.getElementById('cfgCompany').value = cfg.companyName || '';
    document.getElementById('cfgPeriod').value = cfg.fiscalPeriod || '';
    document.getElementById('cfgSystem').value = cfg.systemName || '';
    const titles = cfg.stampTitles || ['内部監査室長', '情報システム部長', '開発責任者', '作成・検証担当'];
    document.getElementById('cfgStamp1').value = titles[0] || '内部監査室長';
    document.getElementById('cfgStamp2').value = titles[1] || '情報システム部長';
    document.getElementById('cfgStamp3').value = titles[2] || '開発責任者';
    document.getElementById('cfgStamp4').value = titles[3] || '作成・検証担当';
  }

  function renderStampBoxes(headerRowId, cellsRowId) {
    const titles = state.orgConfig.stampTitles || ['内部監査室長', '情報システム部長', '開発責任者', '作成・検証担当'];
    const names = state.orgConfig.stampPreviewNames || ['監査 承認', '情シス 承認', '開発 承認', '担当 確認'];
    const headerRow = document.getElementById(headerRowId);
    const cellsRow = document.getElementById(cellsRowId);

    headerRow.innerHTML = titles.map((t) => `<th>${escapeHtml(t)}</th>`).join('');

    const stampDate = '26.11.26';
    cellsRow.innerHTML = titles
      .map((t, idx) => {
        if (!state.showDigitalStamps) {
          return '<td><span class="hanko-blank-hint no-print">（紙押印欄）</span></td>';
        }
        const rawSurname = String(names[idx] || t).split(/[\s　（(]/)[0].slice(0, 3);
        const safeFull = escapeHtml(names[idx] || t);
        return `<td>
          <svg class="hanko-svg-seal" viewBox="0 0 56 56" role="img" aria-label="電子決裁印 ${safeFull}">
            <circle cx="28" cy="28" r="24.5" fill="none" stroke="#C93B3B" stroke-width="1.8" />
            <line x1="7" y1="19.5" x2="49" y2="19.5" stroke="#C93B3B" stroke-width="1" />
            <line x1="7" y1="35.5" x2="49" y2="35.5" stroke="#C93B3B" stroke-width="1" />
            <text x="28" y="15.5" text-anchor="middle" fill="#C93B3B" font-family="Noto Sans JP, sans-serif" font-size="8" font-weight="600">承認済</text>
            <text x="28" y="30.5" text-anchor="middle" fill="#C93B3B" font-family="JetBrains Mono, monospace" font-size="8" font-weight="500">${stampDate}</text>
            <text x="28" y="46.2" text-anchor="middle" fill="#C93B3B" font-family="Noto Sans JP, sans-serif" font-size="10" font-weight="600">${escapeHtml(rawSurname)}</text>
          </svg>
        </td>`;
      })
      .join('');
  }

  function populateVersionDropdown(versions) {
    const sel = document.getElementById('versionFilter');
    const prev = state.versionFilter;
    const opts = ['<option value="ALL">全リリースバージョン</option>'];
    for (const v of versions || []) {
      const tag = v.released ? 'リリース済' : '未リリース';
      opts.push(
        `<option value="${escapeHtml(v.name)}">${escapeHtml(v.name)}（${tag}${v.releaseDate ? ': ' + escapeHtml(v.releaseDate) : ''}）</option>`
      );
    }
    sel.innerHTML = opts.join('');
    if ((versions || []).some((v) => v.name === prev)) {
      sel.value = prev;
    } else {
      state.versionFilter = 'ALL';
      sel.value = 'ALL';
    }
  }

  function renderChangeLedger() {
    const ledger = state.currentChangeLedger;
    if (!ledger) {
      return;
    }

    document.getElementById('kpiChangeTotal').textContent = `${ledger.metrics.totalTickets}件`;
    document.getElementById('kpiChangeDeployedSub').textContent = `本番反映済: ${ledger.metrics.deployedCount}件`;
    document.getElementById('kpiComplianceRate').textContent = `${ledger.metrics.complianceRatePct.toFixed(1)}%`;
    document.getElementById('kpiSodCount').textContent = `${ledger.metrics.sodViolationCount}件`;
    document.getElementById('kpiMissingRetroCount').textContent = `${ledger.metrics.missingApprovalCount}件 / ${ledger.metrics.retroactiveCount}件`;

    const compCard = document.getElementById('kpiComplianceCard');
    compCard.className =
      'kpi-card ' + (ledger.metrics.complianceRatePct >= 99.9 ? 'kpi-ok' : 'kpi-warn');

    document.getElementById('chgAddresseeText').textContent = state.orgConfig.addresseeFirm;
    document.getElementById('chgCompanyText').textContent = state.orgConfig.companyName;
    document.getElementById('chgDocNoText').textContent = ledger.documentNo;
    document.getElementById('chgPeriodText').textContent = state.orgConfig.fiscalPeriod;
    document.getElementById('chgGeneratedAtText').textContent = ledger.generatedAtJst;
    document.getElementById('chgSystemText').textContent = `${state.orgConfig.systemName} ［対象PJ: ${ledger.projectKey}］`;

    renderStampBoxes('changeStampHeaders', 'changeStampCells');

    const visibleRows = ledger.rows.filter((r) => {
      if (state.verdictFilter === 'FINDINGS_ONLY') {
        return r.controlVerdict === 'NON_COMPLIANT' || r.controlVerdict === 'CONDITIONAL_EMERGENCY';
      }
      if (state.verdictFilter === 'COMPLIANT_ONLY') {
        return r.controlVerdict === 'COMPLIANT';
      }
      return true;
    });

    const tbody = document.getElementById('changeLedgerBody');
    if (visibleRows.length === 0) {
      tbody.innerHTML =
        '<tr><td colspan="7" style="text-align:center; padding:20px; color:#64748b;">該当条件に一致する変更管理チケットはありません。</td></tr>';
    } else {
      tbody.innerHTML = visibleRows
        .map((r, idx) => {
          const rowClass =
            r.controlVerdict === 'NON_COMPLIANT'
              ? 'row-finding clickable-row'
              : r.controlVerdict === 'CONDITIONAL_EMERGENCY'
                ? 'row-warn clickable-row'
                : 'clickable-row';

          const pillClass =
            r.controlVerdict === 'COMPLIANT'
              ? 'verdict-ok'
              : r.controlVerdict === 'NON_COMPLIANT'
                ? 'verdict-ng'
                : r.controlVerdict === 'CONDITIONAL_EMERGENCY'
                  ? 'verdict-warn'
                  : 'verdict-neutral';

          return `<tr class="${rowClass}" data-row-index="${idx}" data-issue-key="${escapeHtml(r.issueKey)}" title="クリックしてChangelog変更差分エビデンスを表示">
            <td>
              <span class="issue-key-pill">${escapeHtml(r.issueKey)}</span>
              <div style="font-size:10.5px; color:#64748b; margin-top:3px;">${escapeHtml(r.currentStatus)}</div>
            </td>
            <td>
              <strong>${escapeHtml(r.releaseVersion)}</strong>
              <div style="font-size:11px; color:#475569; margin-top:2px;">${escapeHtml(r.changeCategory)}</div>
            </td>
            <td>
              <div style="font-weight:600; color:#1e293b;">${escapeHtml(r.summary)}</div>
              <div style="font-size:11px; color:#64748b;">種別: ${escapeHtml(r.issueType)}</div>
            </td>
            <td>
              <div style="color:#1e293b;">起票: ${escapeHtml(r.requesterName)}</div>
              <div style="font-size:11px; color:#475569;">実装: ${escapeHtml(r.developerName)}</div>
              <div style="font-size:10.5px; color:#64748b;">${escapeHtml(r.createdAtJst)}</div>
            </td>
            <td>
              <div style="font-weight:600; color:#1e293b;">${escapeHtml(r.approverName)}</div>
              <div style="font-size:10.5px; color:#475569;">${escapeHtml(r.approvedAtJst)}</div>
              <span class="diff-code">${escapeHtml(r.approvalDiff)}</span>
            </td>
            <td>
              <div>${escapeHtml(r.deployerName)}</div>
              <div style="font-size:10.5px; color:#475569;">${escapeHtml(r.deployedAtJst)}</div>
              <span class="diff-code">${escapeHtml(r.deployDiff)}</span>
            </td>
            <td>
              <span class="verdict-pill ${pillClass}">${escapeHtml(r.controlVerdictLabel)}</span>
              <div class="hash-mono" style="margin-top:4px; color:#475569;">#${escapeHtml(r.shortRowHash)}</div>
            </td>
          </tr>`;
        })
        .join('');
    }

    document.getElementById('changeAuditHashDisplay').textContent = ledger.auditHash;

    tbody.querySelectorAll('tr.clickable-row').forEach((tr) => {
      tr.addEventListener('click', () => {
        const key = tr.getAttribute('data-issue-key');
        const target = ledger.rows.find((item) => item.issueKey === key);
        if (target) {
          openChangelogModal(target);
        }
      });
    });
  }

  function renderAccessLedger() {
    const ledger = state.currentAccessLedger;
    if (!ledger) {
      return;
    }

    document.getElementById('kpiAccTotal').textContent = `${ledger.metrics.totalAccounts}名`;
    document.getElementById('kpiAccPriv').textContent = `${ledger.metrics.privilegedCount}名`;
    document.getElementById('kpiAccRemnant').textContent = `${ledger.metrics.inactiveRemnantCount}名`;
    document.getElementById('kpiAccDormantSod').textContent = `${ledger.metrics.dormantCount}名 / ${ledger.metrics.sodConflictCount}名`;

    document.getElementById('accAddresseeText').textContent = state.orgConfig.addresseeFirm;
    document.getElementById('accCompanyText').textContent = state.orgConfig.companyName;
    document.getElementById('accDocNoText').textContent = ledger.documentNo;
    document.getElementById('accPeriodText').textContent = state.orgConfig.fiscalPeriod;
    document.getElementById('accGeneratedAtText').textContent = ledger.generatedAtJst;

    renderStampBoxes('accessStampHeaders', 'accessStampCells');

    const decisionOptions = [
      '継続承認',
      '特権継続承認',
      '分掌統制付き継続',
      '利用要否確認・停止',
      'ロール縮小・権限剥奪',
      '即時剥奪手配済'
    ];

    const tbody = document.getElementById('accessLedgerBody');
    tbody.innerHTML = ledger.rows
      .map((r) => {
        const rowCls =
          r.riskLevel === 'CRITICAL'
            ? 'row-finding'
            : r.riskLevel === 'HIGH' || r.riskLevel === 'MEDIUM'
              ? 'row-warn'
              : '';

        const statusBadge = r.active
          ? '<span class="verdict-pill verdict-ok">有効アカウント</span>'
          : '<span class="verdict-pill verdict-ng">無効化済（退職・満了）</span>';

        const privFlags = [];
        if (r.isPrivileged) {
          privFlags.push('<span class="verdict-pill verdict-warn">特権Admin</span>');
        }
        if (r.hasSodConflict) {
          privFlags.push('<span class="verdict-pill verdict-ng">開発×承認兼務</span>');
        }
        if (privFlags.length === 0) {
          privFlags.push('<span class="verdict-pill verdict-neutral">一般権限（分掌適正）</span>');
        }

        const selectHtml = `<select class="access-decision-select" data-account-id="${escapeHtml(r.accountId)}" aria-label="棚卸し判定選択">
          ${decisionOptions
            .map(
              (opt) =>
                `<option value="${escapeHtml(opt)}"${opt === r.finalDecision ? ' selected' : ''}>${escapeHtml(opt)}</option>`
            )
            .join('')}
        </select>`;

        return `<tr class="${rowCls}">
          <td>
            <div style="font-weight:600; color:#1e293b;">${escapeHtml(r.displayName)}</div>
            <div class="hash-mono" style="color:#64748b;">ID: ${escapeHtml(r.accountId)}</div>
          </td>
          <td>
            <div>${escapeHtml(r.accountTypeLabel)}</div>
            <div style="margin-top:4px;">${statusBadge}</div>
          </td>
          <td>
            ${r.roles.map((role) => `<div class="diff-code" style="margin:2px 2px 2px 0;">${escapeHtml(role)}</div>`).join('')}
          </td>
          <td>${privFlags.join('<div style="height:4px;"></div>')}</td>
          <td>
            <div>${escapeHtml(r.lastActiveJst)}</div>
            <div style="font-size:11px; color:#475569;">
              ${r.inactiveDays !== null ? `未稼働: ${r.inactiveDays}日` : '集計対象外'}
            </div>
          </td>
          <td>${escapeHtml(r.auditFinding)}</td>
          <td>
            ${selectHtml}
            <div class="hash-mono" style="margin-top:4px; color:#475569;">#${escapeHtml(r.shortRowHash)}</div>
          </td>
        </tr>`;
      })
      .join('');

    document.getElementById('accessAuditHashDisplay').textContent = ledger.auditHash;

    tbody.querySelectorAll('.access-decision-select').forEach((sel) => {
      sel.addEventListener('change', async (ev) => {
        const accountId = ev.target.getAttribute('data-account-id');
        const decision = ev.target.value;
        state.reviewDecisions[accountId] = decision;
        await recomputeLedgers(false);
        showToast(`棚卸し判定を「${decision}」に更新し、SHA-256証跡ハッシュを再計算しました。`);
      });
    });
  }

  function openChangelogModal(row) {
    document.getElementById('modalIssueKey').textContent = `${row.issueKey}（${row.releaseVersion}）`;
    document.getElementById('modalTitle').textContent = row.summary;
    document.getElementById('modalRowHash').textContent = row.rowHash;

    const findingsBox = document.getElementById('modalFindingsBox');
    if (row.controlFindings.length === 0) {
      findingsBox.innerHTML =
        '<div class="verify-banner valid" style="margin:0;">［統制評価：適合］独立した承認者による事前承認および本番リリース履歴が確認されました。</div>';
    } else {
      findingsBox.innerHTML = row.controlFindings
        .map(
          (f) =>
            `<div class="verify-banner invalid" style="margin:0 0 8px 0;">［統制指摘：${escapeHtml(f.code)}］${escapeHtml(f.message)}</div>`
        )
        .join('');
    }

    const tbody = document.getElementById('modalChangelogBody');
    if (row.auditDiffTrail.length === 0) {
      tbody.innerHTML =
        '<tr><td colspan="5" style="text-align:center;">記録されたフィールド変更履歴はありません。</td></tr>';
    } else {
      tbody.innerHTML = row.auditDiffTrail
        .map(
          (d) => `<tr>
            <td>${escapeHtml(d.timestampJst)}</td>
            <td><strong>${escapeHtml(d.actorName)}</strong><br/><span class="hash-mono">${escapeHtml(d.actorAccountId)}</span></td>
            <td><code>${escapeHtml(d.field)}</code></td>
            <td>${escapeHtml(d.fromValue || '（空欄）')}</td>
            <td><strong>${escapeHtml(d.toValue)}</strong></td>
          </tr>`
        )
        .join('');
    }

    document.getElementById('changelogModal').classList.remove('hidden');
  }

  async function recomputeLedgers(resetVersionDropdown) {
    if (state.isForgeCloud && state.forgeInvoke) {
      try {
        const [chg, acc] = await Promise.all([
          state.forgeInvoke('generateChangeControlLedger', {
            projectKey: state.activeScenarioKey,
            versionName: state.versionFilter
          }),
          state.forgeInvoke('generateAccessReviewLedger', {
            projectKey: state.activeScenarioKey,
            reviewDecisions: state.reviewDecisions
          })
        ]);
        state.currentChangeLedger = chg;
        state.currentAccessLedger = acc;
        if (resetVersionDropdown) {
          populateVersionDropdown(chg.versions || []);
        }
        renderChangeLedger();
        renderAccessLedger();
        return;
      } catch (forgeErr) {
        showToast(`Forge通信エラーのためローカル検証エンジンへフォールバックしました: ${forgeErr.message}`);
      }
    }

    const scenario = getActiveScenario();
    if (resetVersionDropdown) {
      populateVersionDropdown(scenario.versions || []);
    }
    state.currentChangeLedger = buildChangeLedgerLocal(scenario, state.orgConfig, state.versionFilter);
    state.currentAccessLedger = buildAccessLedgerLocal(scenario, state.orgConfig, state.reviewDecisions);
    renderChangeLedger();
    renderAccessLedger();
  }

  /* =========================================================================
     6. ROI Calculator, Ringi Copy, CSV Sample Download & Print Controller
     ========================================================================= */
  function updateRoiCalculator() {
    const tickets = Math.max(1, Number(document.getElementById('roiTicketsPerYear').value) || 180);
    const minsPerTicket = Math.max(1, Number(document.getElementById('roiMinutesPerTicket').value) || 15);
    const reviewsPerYear = Math.max(1, Number(document.getElementById('roiAccessReviewsPerYear').value) || 4);
    const users = Math.max(1, Number(document.getElementById('roiJiraUsers').value) || 50);

    const changeSavedHours = (tickets * minsPerTicket) / 60;
    const accessSavedHours = reviewsPerYear * 4.0;
    const totalSavedHours = Math.round((changeSavedHours + accessSavedHours) * 10) / 10;
    const yenSaved = Math.round(totalSavedHours * 5500);

    const unitUsd = (state.catalog.ctaConfig && state.catalog.ctaConfig.pricingStandardUsd) || 3.5;
    const freeCap = (state.catalog.ctaConfig && state.catalog.ctaConfig.freeUserCap) || 10;
    const monthlyUsd = users <= freeCap ? 0 : Math.round(users * unitUsd * 100) / 100;

    document.getElementById('roiSummaryOutput').textContent =
      `年間 ${totalSavedHours.toFixed(1)} 時間削減（約 ¥${yenSaved.toLocaleString('ja-JP')} 相当の監査証跡作成工数を圧縮）`;
    document.getElementById('roiPlanPriceOutput').textContent =
      monthlyUsd === 0
        ? `想定アプリ利用料：月額 $0（${freeCap}名以下の小規模チーム無償枠対象）`
        : `想定アプリ利用料：月額 $${monthlyUsd.toFixed(2)} USD（${users}ユーザー × $${unitUsd.toFixed(2)} / 30日間無料トライアル付）`;

    return { tickets, totalSavedHours, yenSaved, users, monthlyUsd };
  }

  function copyRingiTemplate() {
    const roi = updateRoiCalculator();
    const text = [
      '【稟議起案メモ】Jira Cloud用 J-SOX変更管理・ISMS権限棚卸し証跡台帳アプリの導入評価について',
      '',
      '1. 導入目的',
      '監査法人向けJ-SOX（IT全般統制：変更管理・職務分掌確認）およびISMS（ISO27001：四半期アクセス権限棚卸し）において、手作業で行っているJira画面のスクリーンショット採取・Excel台帳転記・自己承認目視チェックを自動化する。',
      '',
      '2. セキュリティ適合性（情報システム部確認事項）',
      '・Atlassian純正サーバーレス基盤「Runs on Atlassian」完全準拠',
      '・外部サーバーへのデータ送信（Egress）ゼロ、チケットデータの社外保存なし',
      '・読み取り専用スコープ（read:jira-work / read:jira-user）のみで本番課題の改変リスクなし',
      '',
      '3. 定量効果（ROI試算）',
      `・対象変更チケット年間約 ${roi.tickets} 件 ＋ 権限棚卸し年 ${document.getElementById('roiAccessReviewsPerYear').value} 回`,
      `・削減見込工数：年間 約 ${roi.totalSavedHours.toFixed(1)} 時間（人件費換算 約 ¥${roi.yenSaved.toLocaleString('ja-JP')} / 年）`,
      `・想定コスト：${roi.monthlyUsd === 0 ? '無償枠（10ユーザー以下）' : '月額 $' + roi.monthlyUsd.toFixed(2) + ' USD（初回30日間無料評価）'}`
    ].join('\n');

    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(() => {
        showToast('社内稟議・情シス起案用サマリーをクリップボードにコピーしました。');
      });
    } else {
      showToast('テキストを選択してコピーしてください。');
    }
  }

  function downloadSampleCsv() {
    const csvLines = [
      'Issue key,Summary,Issue Type,Status,Reporter,Assignee,Approver,Approved At,Created,Resolved,Fix Version/s',
      'ERP-301,"売掛金消込バッチの消費税端数ロジック改修",変更要求,本番反映済,田中 太郎,田中 太郎,山本 統制部長,2026-11-10T05:00:00Z,2026-11-01T02:00:00Z,2026-11-11T10:00:00Z,v2026.11',
      'ERP-302,"与信限度額マスタ一括更新API追加（自己承認テスト）",変更要求,本番反映済,佐藤 次郎,佐藤 次郎,佐藤 次郎,2026-11-11T04:00:00Z,2026-11-03T01:30:00Z,2026-11-11T10:15:00Z,v2026.11',
      'ERP-305,"夜間バッチログ出力ローテーション設定変更（未承認テスト）",構成変更,本番反映済,鈴木 三郎,鈴木 三郎,,,2026-11-12T01:00:00Z,2026-11-12T08:30:00Z,v2026.11.1'
    ].join('\r\n');

    const blob = new Blob(['\uFEFF' + csvLines], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = 'sample_jira_jsox_export.csv';
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
    showToast('検証用サンプルJira CSVをダウンロードしました。そのまま左のファイル選択から読み込めます。');
  }

  function exportEvidenceJson() {
    const bundle = {
      exportedAt: new Date().toISOString(),
      runsOnAtlassianCompatible: true,
      changeControlLedger: {
        documentNo: state.currentChangeLedger.documentNo,
        auditHash: state.currentChangeLedger.auditHash,
        canonicalPayload: state.currentChangeLedger.canonicalPayload,
        rows: state.currentChangeLedger.rows
      },
      accessReviewLedger: {
        documentNo: state.currentAccessLedger.documentNo,
        auditHash: state.currentAccessLedger.auditHash,
        canonicalPayload: state.currentAccessLedger.canonicalPayload,
        rows: state.currentAccessLedger.rows
      }
    };
    const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `jsox_audit_evidence_${state.currentChangeLedger.projectKey}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    showToast('SHA-256監査ハッシュ付きの電子証跡JSONを保存しました。');
  }

  function triggerAuditPdfPrint() {
    const printBoth = document.getElementById('chkPrintBothLedgers').checked;
    const viewChange = document.getElementById('view-change');
    const viewAccess = document.getElementById('view-access');
    const paperAccess = document.getElementById('paperAccessReview');

    const wasChangeHidden = viewChange.classList.contains('hidden');
    const wasAccessHidden = viewAccess.classList.contains('hidden');

    if (printBoth) {
      viewChange.classList.remove('hidden');
      viewAccess.classList.remove('hidden');
      paperAccess.classList.add('print-page-break');
    } else if (wasChangeHidden && wasAccessHidden) {
      viewChange.classList.remove('hidden');
    }

    window.print();

    setTimeout(() => {
      paperAccess.classList.remove('print-page-break');
      if (wasChangeHidden) {
        viewChange.classList.add('hidden');
      }
      if (wasAccessHidden) {
        viewAccess.classList.add('hidden');
      }
    }, 400);
  }

  /* =========================================================================
     7. Initialization & Event Wiring
     ========================================================================= */
  async function initializeApp() {
    try {
      const resp = await fetch('./data/sample_jsox_dataset.json');
      if (resp.ok) {
        state.catalog = await resp.json();
      }
    } catch (_localFetchIgnored) {
      state.catalog = EMBEDDED_FALLBACK_DATA;
    }

    const cta = state.catalog.ctaConfig || EMBEDDED_FALLBACK_DATA.ctaConfig;
    const mpLink = document.getElementById('ctaMarketplaceLink');
    if (mpLink && cta.marketplaceListingUrl) {
      mpLink.href = cta.marketplaceListingUrl;
    }

    const forgeInvoke = detectForgeBridge();
    const runtimeBadge = document.getElementById('runtimeModeBadge');
    const licenseBadge = document.getElementById('licenseTierBadge');

    if (forgeInvoke) {
      try {
        const initCtx = await forgeInvoke('getInitialContext', {});
        state.isForgeCloud = true;
        state.forgeInvoke = forgeInvoke;
        state.orgConfig = { ...state.orgConfig, ...(initCtx.orgConfig || {}) };

        runtimeBadge.textContent = 'Jira Cloud 本番接続中（Forge Resolver）';
        licenseBadge.textContent = initCtx.licenseInfo
          ? initCtx.licenseInfo.modeLabel
          : 'ライセンス有効';

        if (Array.isArray(initCtx.projects) && initCtx.projects.length > 0) {
          const dsSel = document.getElementById('datasetSelector');
          dsSel.innerHTML = initCtx.projects
            .map((p) => `<option value="${escapeHtml(p.key)}">[Jira] ${escapeHtml(p.key)}: ${escapeHtml(p.name)}</option>`)
            .join('');
          state.activeScenarioKey = initCtx.activeProjectKey || initCtx.projects[0].key;
          dsSel.value = state.activeScenarioKey;
        }
      } catch (_err) {
        state.isForgeCloud = false;
      }
    }

    if (!state.isForgeCloud) {
      runtimeBadge.textContent = 'ローカル検証モード（外部通信ゼロ ／ CSV・JSON対応）';
      licenseBadge.textContent = '評価・検証モード（10名以下チーム無償枠対応）';
      state.orgConfig = { ...getActiveScenario().orgConfig };
    }

    syncOrgInputsFromState();
    await recomputeLedgers(true);
    updateRoiCalculator();
    loadVerifierFromLedger(state.currentChangeLedger);
  }

  function loadVerifierFromLedger(ledger) {
    if (!ledger) {
      return;
    }
    document.getElementById('verifyExpectedHashInput').value = ledger.auditHash;
    document.getElementById('verifyPayloadTextarea').value = JSON.stringify(ledger.canonicalPayload, null, 2);
    document.getElementById('verifyResultBanner').classList.add('hidden');
  }

  function wireEvents() {
    document.querySelectorAll('.tab-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        const targetTab = btn.getAttribute('data-tab');
        document.querySelectorAll('.tab-btn').forEach((b) => {
          const active = b === btn;
          b.classList.toggle('active', active);
          b.setAttribute('aria-selected', String(active));
        });
        ['change', 'access', 'verify', 'marketplace'].forEach((name) => {
          document.getElementById(`view-${name}`).classList.toggle('hidden', name !== targetTab);
        });
      });
    });

    document.getElementById('datasetSelector').addEventListener('change', async (e) => {
      state.activeScenarioKey = e.target.value;
      state.versionFilter = 'ALL';
      state.reviewDecisions = {};
      if (!state.isForgeCloud) {
        state.orgConfig = { ...getActiveScenario().orgConfig };
        syncOrgInputsFromState();
      }
      await recomputeLedgers(true);
      loadVerifierFromLedger(state.currentChangeLedger);
    });

    document.getElementById('versionFilter').addEventListener('change', async (e) => {
      state.versionFilter = e.target.value;
      await recomputeLedgers(false);
    });

    document.getElementById('verdictFilter').addEventListener('change', (e) => {
      state.verdictFilter = e.target.value;
      renderChangeLedger();
    });

    document.getElementById('btnToggleUpload').addEventListener('click', () => {
      document.getElementById('uploadPanel').classList.toggle('hidden');
    });

    document.getElementById('btnToggleOrgConfig').addEventListener('click', () => {
      document.getElementById('orgConfigDrawer').classList.toggle('hidden');
    });

    document.getElementById('chkShowDigitalStamps').addEventListener('change', (e) => {
      state.showDigitalStamps = e.target.checked;
      renderChangeLedger();
      renderAccessLedger();
    });

    document.getElementById('btnApplyOrgConfig').addEventListener('click', async () => {
      state.orgConfig = {
        ...state.orgConfig,
        addresseeFirm: document.getElementById('cfgAddressee').value.trim(),
        companyName: document.getElementById('cfgCompany').value.trim(),
        fiscalPeriod: document.getElementById('cfgPeriod').value.trim(),
        systemName: document.getElementById('cfgSystem').value.trim(),
        stampTitles: [
          document.getElementById('cfgStamp1').value.trim() || '内部監査室長',
          document.getElementById('cfgStamp2').value.trim() || '情報システム部長',
          document.getElementById('cfgStamp3').value.trim() || '開発責任者',
          document.getElementById('cfgStamp4').value.trim() || '作成・検証担当'
        ]
      };
      if (state.isForgeCloud && state.forgeInvoke) {
        await state.forgeInvoke('saveOrgAuditConfig', { orgConfig: state.orgConfig });
      }
      await recomputeLedgers(false);
      showToast('提出先・会社名・4連押印欄を更新し、SHA-256ハッシュを再計算しました。');
    });

    document.getElementById('btnPrintPdf').addEventListener('click', triggerAuditPdfPrint);
    document.getElementById('btnExportJson').addEventListener('click', exportEvidenceJson);
    document.getElementById('btnDownloadSampleCsv').addEventListener('click', downloadSampleCsv);

    document.getElementById('csvFileInput').addEventListener('change', async (e) => {
      const file = e.target.files && e.target.files[0];
      if (!file) {
        return;
      }
      try {
        const buffer = await file.arrayBuffer();
        let text = new TextDecoder('utf-8', { fatal: false }).decode(buffer);
        if (text.includes('\uFFFD')) {
          try {
            text = new TextDecoder('shift_jis').decode(buffer);
          } catch (_sjisIgnored) {
            /* keep utf-8 */
          }
        }
        state.customScenario = convertCsvToScenario(text, file.name);
        const sel = document.getElementById('datasetSelector');
        let customOpt = sel.querySelector('option[value="CUSTOM-IMPORT"]');
        if (!customOpt) {
          customOpt = document.createElement('option');
          customOpt.value = 'CUSTOM-IMPORT';
          sel.appendChild(customOpt);
        }
        customOpt.textContent = state.customScenario.scenarioLabel;
        sel.value = 'CUSTOM-IMPORT';
        state.activeScenarioKey = 'CUSTOM-IMPORT';
        state.versionFilter = 'ALL';
        await recomputeLedgers(true);
        showToast(`CSV「${file.name}」から ${state.customScenario.issues.length} 件の変更証跡を取り込みました。`);
      } catch (err) {
        showToast(`CSV取込エラー: ${err.message}`);
      }
    });

    document.getElementById('jsonFileInput').addEventListener('change', async (e) => {
      const file = e.target.files && e.target.files[0];
      if (!file) {
        return;
      }
      try {
        const rawText = await file.text();
        const parsed = JSON.parse(rawText);
        const issues = Array.isArray(parsed.issues)
          ? parsed.issues
          : Array.isArray(parsed)
            ? parsed
            : null;
        if (!issues) {
          throw new Error('JSON内に issues 配列が見つかりません。');
        }
        const projKey =
          issues[0] && issues[0].key && issues[0].key.includes('-')
            ? issues[0].key.split('-')[0]
            : 'JSON';

        state.customScenario = {
          scenarioId: 'CUSTOM-IMPORT',
          scenarioLabel: `ローカルJSON取込（${file.name} / ${issues.length}件）`,
          projectKey: projKey,
          projectName: `Jira REST JSON取込 (${file.name})`,
          referenceTimestamp: new Date().toISOString(),
          orgConfig: { ...state.orgConfig },
          versions: [],
          issues,
          accessReview: parsed.accessReview || { roleDetails: [], usersMap: {} }
        };
        const sel = document.getElementById('datasetSelector');
        let customOpt = sel.querySelector('option[value="CUSTOM-IMPORT"]');
        if (!customOpt) {
          customOpt = document.createElement('option');
          customOpt.value = 'CUSTOM-IMPORT';
          sel.appendChild(customOpt);
        }
        customOpt.textContent = state.customScenario.scenarioLabel;
        sel.value = 'CUSTOM-IMPORT';
        state.activeScenarioKey = 'CUSTOM-IMPORT';
        await recomputeLedgers(true);
        showToast(`Jira JSON「${file.name}」（${issues.length}件）を解析しました。`);
      } catch (err) {
        showToast(`JSON取込エラー: ${err.message}`);
      }
    });

    /* Tab 3: SHA-256 Verifier */
    document.getElementById('btnLoadCurrentChangeToVerify').addEventListener('click', () => {
      loadVerifierFromLedger(state.currentChangeLedger);
      showToast('現在の変更管理台帳ペイロードをセットしました。');
    });

    document.getElementById('btnLoadCurrentAccessToVerify').addEventListener('click', () => {
      loadVerifierFromLedger(state.currentAccessLedger);
      showToast('現在のアクセス権限棚卸し台帳ペイロードをセットしました。');
    });

    document.getElementById('btnRunHashVerify').addEventListener('click', () => {
      const banner = document.getElementById('verifyResultBanner');
      try {
        const expected = document.getElementById('verifyExpectedHashInput').value.trim().toLowerCase();
        const payloadObj = JSON.parse(document.getElementById('verifyPayloadTextarea').value);
        const computed = sha256HexSync(payloadObj);
        banner.classList.remove('hidden', 'valid', 'invalid');
        if (computed === expected) {
          banner.classList.add('valid');
          banner.textContent = `［検算結果：完全一致（改ざんなし）］再計算ハッシュ ${computed} は調書記載の期待値と100%一致しました。`;
        } else {
          banner.classList.add('invalid');
          banner.textContent = `［検算警告：ハッシュ不一致を検知］再計算値 ${computed} !== 期待値 ${expected}（証跡データの事後改変または破損の疑い）`;
        }
      } catch (err) {
        banner.classList.remove('hidden', 'valid');
        banner.classList.add('invalid');
        banner.textContent = `JSON構文エラー: ${err.message}`;
      }
    });

    document.getElementById('btnSimulateTamper').addEventListener('click', () => {
      loadVerifierFromLedger(state.currentChangeLedger);
      const area = document.getElementById('verifyPayloadTextarea');
      const obj = JSON.parse(area.value);
      if (Array.isArray(obj.rowDigests) && obj.rowDigests.length > 0) {
        obj.rowDigests[0].controlVerdict = 'TAMPERED_BY_UNAUTHORIZED_EDIT';
      } else {
        obj.companyName = obj.companyName + '（改ざんテスト）';
      }
      area.value = JSON.stringify(obj, null, 2);
      document.getElementById('btnRunHashVerify').click();
    });

    document.getElementById('verifyJsonFileInput').addEventListener('change', async (e) => {
      const file = e.target.files && e.target.files[0];
      if (!file) {
        return;
      }
      try {
        const parsed = JSON.parse(await file.text());
        const target = parsed.changeControlLedger || parsed;
        document.getElementById('verifyExpectedHashInput').value = target.auditHash || '';
        document.getElementById('verifyPayloadTextarea').value = JSON.stringify(
          target.canonicalPayload || target,
          null,
          2
        );
        document.getElementById('btnRunHashVerify').click();
      } catch (err) {
        showToast(`検算ファイル読込エラー: ${err.message}`);
      }
    });

    /* Tab 4: ROI & Waitlist CTA */
    ['roiTicketsPerYear', 'roiMinutesPerTicket', 'roiAccessReviewsPerYear', 'roiJiraUsers'].forEach((id) => {
      document.getElementById(id).addEventListener('input', updateRoiCalculator);
    });
    document.getElementById('btnCopyRingi').addEventListener('click', copyRingiTemplate);

    document.getElementById('waitlistForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const company = document.getElementById('wlCompany').value.trim();
      const email = document.getElementById('wlEmail').value.trim();
      const useCase = document.getElementById('wlUseCase').value;
      const cta = state.catalog.ctaConfig || EMBEDDED_FALLBACK_DATA.ctaConfig;
      const feedback = document.getElementById('waitlistFeedback');

      const record = { company, email, useCase, requestedAt: new Date().toISOString() };
      try {
        const prev = JSON.parse(localStorage.getItem('jsox_trial_waitlist_v1') || '[]');
        prev.push(record);
        localStorage.setItem('jsox_trial_waitlist_v1', JSON.stringify(prev));
      } catch (_storageIgnored) {
        /* ignore private mode restriction */
      }

      if (cta.waitlistFormUrl && cta.waitlistFormUrl.startsWith('https://')) {
        try {
          await fetch(cta.waitlistFormUrl, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
            body: JSON.stringify(record)
          });
        } catch (_netErr) {
          /* fallback message below */
        }
      }

      feedback.classList.remove('hidden');
      feedback.textContent = `［受付完了］${company} 様（${email}）向けに「先行トライアル案内・情報システム部セキュリティチェックシート回答書」リクエストを記録しました。`;
      showToast('先行トライアル・セキュリティ回答書リクエストを受け付けました。');
    });

    /* Modal close */
    document.getElementById('btnCloseModal').addEventListener('click', () => {
      document.getElementById('changelogModal').classList.add('hidden');
    });
    document.getElementById('changelogModal').addEventListener('click', (e) => {
      if (e.target.id === 'changelogModal') {
        document.getElementById('changelogModal').classList.add('hidden');
      }
    });
  }

  if (typeof document !== 'undefined') {
    document.addEventListener('DOMContentLoaded', () => {
      wireEvents();
      initializeApp();
    });
  }
})();
