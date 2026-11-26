# Venture 01: J-SOX 変更管理証跡・ISMS権限棚卸し台帳 for Jira (Atlassian Forge)

日本の上場企業・IPO準備企業（N-2〜直前期）・ISMS（ISO/IEC 27001）認証取得企業が、四半期ごとの内部統制監査および監査法人（トーマツ・あずさ・EY新日本・PwCあらた等）への証跡提出で直面する**「Jira画面のスクリーンショット手作業貼付・Excel転記・自己承認の目視チェック地獄」**をワンクリックで解消する **Atlassian Forge 純正アプリ ＆ ブラウザ完結インタラクティブ検証デモ** です。

---

## 1. なぜこのプロダクトが強いのか（参入障壁・経済性・セキュリティ）

1. **Runs on Atlassian 完全準拠（情シスセキュリティ審査フリーパス）**
   - `manifest.yml` の要求スコープは読み取り専用の `read:jira-work`・`read:jira-user` とAtlassian暗号化領域 `storage:app` の3つのみ。
   - **外部サーバーへの通信（Egress）が完全にゼロ**であるため、金融機関・上場企業の情報システム部が最も嫌う「社外クラウドへのチケット情報送信リスク」が存在せず、稟議を最短で通過します。
2. **インフラ維持費 $0 ＆ Atlassian Marketplace 手数料 0%（累計売上 $1M まで）**
   - 計算処理・ストレージともに Atlassian Forge サーバーレス基盤上で稼働するため、開発者側のクラウドサーバー費用は **$0/月**。
   - Atlassian Forge ネイティブアプリ優遇プログラムにより、累計売上 $1,000,000（約1.5億円）到達までプラットフォーム手数料 **0%〜低率優遇** の恩恵を受けられます。
3. **海外製コンプライアンスアプリが絶対に作らない「日本の監査実務仕様」**
   - **ITGC 統制点 C-01（未承認リリース検知）**：承認ステータスを経由せず本番反映された課題を自動抽出。
   - **ITGC 統制点 C-02（職務分掌抵触・自己承認検知）**：起票者または実装担当者と承認者の `accountId` が同一の「自己承認」を一発で赤色ハイライト。
   - **ITGC 統制点 C-03（緊急変更・事後承認時刻整合チェック）**：Hotfix等で本番反映後に事後承認されたチケットを識別し、緊急変更手続書との突合対象として明示。
   - **ISMS 管理策 5.18 / 8.2（退職者・業務委託満了アカウント権限残存＆90日休眠ID検知）**：無効化済アカウントにプロジェクトロールが残存している状態を CRITICAL 指摘として自動抽出。
   - **A4横・4連決裁押印欄（印鑑枠／電子朱肉印切替）＋ 正規化JSON SHA-256 改ざん防止ハッシュ証明付きPDF出力**。

---

## 2. ディレクトリ構成

```text
ventures/01_jsox_forge/
├── manifest.yml                       # Atlassian Forge マニフェスト（最小権限・外部通信ゼロ）
├── package.json                       # Forge 依存定義・構文検査・単体テストスクリプト
├── src/
│   ├── auditEngine.js                 # J-SOX ITGC / ISMS 統制判定＆正規化SHA-256ハッシュコアエンジン
│   └── index.js                       # @forge/resolver + @forge/api Jira Cloud本番リゾルバー
├── static/
│   └── audit-ui/                      # Forge Custom UI 兼 スタンドアロンWeb検証デモ（ビルド不要）
│       ├── index.html                 # 日本語エンタープライズ監査台帳UI・A4印刷レイアウト
│       ├── styles.css                 # 画面デザイン＆ @media print A4横・押印欄専用スタイル
│       ├── app.js                     # Forge連携 ＋ ローカルCSV/JSON解析 ＋ RFC6234 SHA-256検算
│       ├── audit-icon.svg             # アプリアイコン
│       └── data/
│           └── sample_jsox_dataset.json # 東証プライム決済基盤＆IPO準備企業のリアル検証データ
├── tests/
│   └── verify_resolver.js             # Node.js 自動検証スイート（Resolverモック・SHA-256・統制検査）
└── .github/
    └── workflows/
        └── deploy.yml                 # GitHub Pages 自動公開ワークフロー（Stage-1 需要検証用）
```

---

## 3. Stage-1：固定費0円での事前需要検証手順（バーチャルオフィス契約前）

有料課金（Atlassian Marketplace Paid via Atlassian / Stripe連携）を有効化して特定商取引法表記用のバーチャルオフィス（月660円〜）を契約する前に、**完全無料（$0）**で実際の情シス・内部監査担当者からの引き合い（ウェイトリスト登録）を計測できます。

### 手順A：手元PCでの即時プレビュー（3秒）
リポジトリルートからランチャースクリプトを実行するか、`static/audit-ui` をローカルHTTPサーバーで開きます。

```powershell
# ルートディレクトリの統合ランチャーを使う場合
.\ventures\deploy_venture.ps1 -Venture 01 -LocalPreview

# 単体でPython標準サーバーを起動する場合
python -m http.server 8090 --directory ventures/01_jsox_forge/static/audit-ui
```
ブラウザで `http://localhost:8090` を開くと、以下をその場で体験できます：
1. **シナリオA／B切替**：自己承認（`PAY-1408`）や業務委託契約満了者の権限残存（`ext-kato-09`）が自動検知される様子を確認。
2. **自社Jira CSVのローカル投入**：画面上部の「CSV / JSON取込」から「サンプルCSVを入手」を押し、そのままCSVを選択すると外部送信ゼロで台帳化される動作を確認。
3. **A4 PDF出力**：「A4 PDF出力」を押し、4連決裁押印欄（朱肉丸印SVG／紙押印空欄切替）とSHA-256ハッシュフッター付きのA4横PDFが生成されることを確認。
4. **1文字改ざん検知デモ**：「SHA-256 ハッシュ検算」タブで「1文字改ざんテストを実行」をクリックし、不正書き換えが即座に検知されることを確認。

### 手順B：GitHub Pages への無料公開とリード獲得判定
`static/audit-ui/data/sample_jsox_dataset.json` 内の `"waitlistFormUrl"` に無料の Formspree または Google フォーム受信URLを設定し、GitHub Pages へ公開します。
- Zenn / Qiita / Note 等で『Jiraの変更管理・権限棚卸しCSVをブラウザ内（外部送信ゼロ）で監査法人提出用A4押印PDF＆SHA-256証跡に変換する無料ツールを公開した』と技術記事を投稿。
- **撤退・投資判断ライン**：「自社Jira環境へのネイティブ導入・セキュリティチェックシート請求」が **5社以上** 集まった時点で初めてバーチャルオフィス契約および Atlassian Marketplace 有償審査へ進むことで、金銭リスク0円で確実に立ち上げられます。

---

## 4. Stage-2：Atlassian Forge 実環境デプロイ手順（Jira Cloud 本番導入）

### 前提条件
- Node.js `v20.x` または `v22.x` 以上
- Atlassian Developer アカウントおよび開発用無料 Jira Cloud サイト（`https://go.atlassian.com/cloud-dev` で無料発行可能）

### デプロイコマンド（コピペ実行）

```bash
# 1. 作業ディレクトリへ移動し依存パッケージをインストール
cd ventures/01_jsox_forge
npm install

# 2. 構文チェックおよびローカル単体検証スイートの実行
npm run lint:syntax
npm test

# 3. Atlassian Forge CLI のインストールとログイン（初回のみ）
npm install -g @forge/cli
forge login

# 4. アプリの新規登録（manifest.yml の app.id が自アカウント専用ARIへ自動更新されます）
forge register "J-SOX Audit Ledger for Jira"

# 5. 開発環境および本番環境へのデプロイ
forge deploy --environment development
forge deploy --environment production

# 6. 開発用 Jira Cloud サイトへのインストールと動作確認
forge install --product jira --site your-dev-site.atlassian.net --environment development
```

> **ライセンス動作の確認方法**：
> Forge CLI では `--license` フラグ（`forge install --license active` / `forge install --license inactive`）を使って、有償ライセンス有効時・10名以下無償枠・未契約フォールバックの各挙動を開発環境でテストできます。

---

## 5. Atlassian Marketplace 審査・出品用コピー（そのまま使える掲載文面）

### アプリ名（日本語 / 英語併記）
**J-SOX & ISMS Audit Trail Ledger for Jira (変更管理証跡・権限棚卸しA4台帳)**

### ショートサマリー（140文字以内）
Generate tamper-evident Japanese J-SOX ITGC change control & ISO27001 access review A4 PDF ledgers with SoD check & SHA-256 seal. Zero egress.

### 詳細説明文（Marketplace Overview 用）
**監査法人へのJ-SOX（IT全般統制）・ISMS（ISO27001）証跡提出から、スクリーンショット貼付と目視チェックをなくします。**

* **変更管理証跡台帳（ITGC Change Control）**：リリースバージョン別の変更課題一覧から `changelog` を自動解析し、起票者・変更承認者・ステータス遷移差分・本番反映実施者を時系列で抽出。
* **3大統制不備の自動ハイライト**：
  1. **承認なき本番リリース（C-01）**の検出
  2. **起票・開発者による自己承認／職務分掌違反（C-02）**の自動照合
  3. **緊急変更における事後承認（C-03）**の時刻整合チェック
* **アクセス権限・特権ID棚卸し台帳（ISMS A.5.18 / A.8.32）**：プロジェクトロール割当と最終稼働日を突合し、**退職・契約満了（無効化済）アカウントの権限残存**および**90日超休眠アカウント**を自動抽出。
* **日本監査法人提出フォーマット対応**：4連決裁押印欄（役職名カスタマイズ・紙押印用空欄切替対応）＋ 正規化JSON **SHA-256 改ざん防止ハッシュ証明**付き A4横PDF出力。
* **100% Runs on Atlassian（外部通信ゼロ）**：顧客データは一切社外サーバーへ送信されません。情報システム部のセキュリティ審査を最短でクリアできます。

### 推奨価格設定（Paid via Atlassian）
- **1〜10 ユーザー**：月額 **$0（小規模・IPO準備初期チーム無償枠）**
- **11〜100 ユーザー**：月額 **$3.50 / user**（例：50名規模で月額 $175 ≒ 約2.6万円。四半期ごとの監査対応工数15〜20時間削減で初月から黒字化）
- **101ユーザー以上**：ボリュームディスカウント自動適用
