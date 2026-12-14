# Metisa

Metisa は、情報を整理・共有するための Web ワークスペースです。
Wiki・Ticket・DB・Board・Feed を、ひとつの画面とひとつのアカウントでまとめて使えます。

データベースや Rails などのフレームワークは使わず、Ruby の標準ライブラリだけで作った CGI アプリケーションです。データは JSON ファイルで保存します。

## アプリケーション

| アプリ | 内容 |
|---|---|
| **Wiki** | 階層型の Wiki。WYSIWYG エディタ、更新履歴・差分比較、被リンク、ページごとの絵文字アイコン、ウィジェット（目次・子ページ一覧・Board・DB・チケット・地図など） |
| **Ticket** | Jira 風のチケット管理。ボード・一覧・タイムライン、親子チケット、コメント、更新履歴 |
| **DB** | 自作のテーブル（スキーマ／テーブル／要素）。型・必須・重複不可の定義、CSV からのテーブル作成 |
| **Board** | ホワイトボード。図形や線でフロー図を描き、図形から Wiki ページや Ticket へリンクできる |
| **Feed** | RSS リーダー。未読管理、スター、音声・動画の連続再生 |

全アプリ共通の機能：横断検索、通知、ウォッチ、プロフィール、アプリ横断の「最近の更新」、ごみ箱、PC・スマートフォン対応。

### 画面イメージ:Wiki
<img width="1100" height="760" alt="image" src="https://github.com/user-attachments/assets/1b684426-d69c-4ece-885b-8657f40e0daa" />

### 画面イメージ:Ticket
<img width="1100" height="500" alt="image" src="https://github.com/user-attachments/assets/6c8c2d3a-46ff-4e0d-b7d3-4aa3abc27867" />

### 画面イメージ:DB
<img width="1200" height="900" alt="image" src="https://github.com/user-attachments/assets/1a33a156-05e7-43a6-8d16-5266f4d502bc" />

### 画面イメージ:Board
<img width="1200" height="760" alt="image" src="https://github.com/user-attachments/assets/dbf5669c-07a4-445b-8f16-cdf27398bfcf" />

### 画面イメージ:Feed
<img width="1200" height="760" alt="image" src="https://github.com/user-attachments/assets/12e6a490-65d6-4f8c-a8b4-d4f93ab82826" />

## このリポジトリの構成

| フォルダ | 内容 | 向いている使い方 |
|---|---|---|
| [`metisa/`](metisa) | **認証あり版**。Google アカウント／Microsoft Entra ID でログインし、許可したメールアドレスだけが使えます | レンタルサーバーなどに置いて、複数人で使う |
| [`metisa_noauth/`](metisa_noauth) | **認証なし版**。ログイン画面がなく、Docker コンテナですぐ動きます | 自分のパソコンで、自分専用に使う |

## 認証なし版を使う（Docker・おすすめ）

自分専用で試すなら、これが一番簡単です。

> ⚠️ **認証がありません。** 開いた人は全員、同じ 1 人のユーザーとして使えます。ポートは自分のパソコンだけ（`127.0.0.1`）に公開する設定にしています。外部に公開するときは、前段のリバースプロキシなどで必ず認証を付けてください。

### 方法 1：Releases のイメージを使う

[Releases](https://github.com/tetsuwan30/Metisa/releases) から、お使いの CPU に合うイメージ（`.tar.gz`）をダウンロードします。

| 環境 | ファイル |
|---|---|
| 一般的な PC（Intel／AMD） | `metisa-<日付>-noauth-amd64.tar.gz` |
| Apple Silicon の Mac、Raspberry Pi（64bit）など | `metisa-<日付>-noauth-arm64.tar.gz` |

CPU がわからないときは、`uname -m` を実行してください。`x86_64` なら amd64、`aarch64` か `arm64` なら arm64 です。

```bash
# 1. イメージを読み込む（ファイル名は、ダウンロードしたものに）
docker load < metisa-<日付>-noauth-amd64.tar.gz

# 2. docker-compose.yml を作る（下記）

# 3. 起動する
docker compose up -d
```

`docker-compose.yml`（`image:` は、読み込んだイメージ名に合わせてください。`docker images` で確認できます）

```yaml
services:
  metisa:
    image: metisa:<日付>-noauth
    ports:
      - "127.0.0.1:8080:80"
    volumes:
      - metisa-data:/var/www/html/data
    restart: unless-stopped
volumes:
  metisa-data:
```

<http://localhost:8080/> を開くと使えます。

### 方法 2：ソースからビルドする

```bash
git clone https://github.com/tetsuwan30/Metisa.git
cd Metisa/metisa_noauth
docker compose up -d --build
```

### 止める・消す

| 操作 | コマンド |
|---|---|
| 止める（データは残る） | `docker compose down` |
| 再開する | `docker compose up -d` |
| データも含めて全部消す | `docker compose down -v` |

データ（Wiki・Ticket・DB・Board・Feed）は、Docker のボリューム `metisa-data` に保存されます。コンテナを作り直しても消えません。バックアップは、ボリュームの中身をコピーしてください。

```bash
docker run --rm -v metisa-data:/d -v "$PWD":/b busybox tar czf /b/metisa-data.tgz -C /d .
```

## 認証あり版をレンタルサーバーに置く

Ruby 2.6 の CGI が使えるレンタルサーバー（動作は、ロリポップ！で確認しています）に、`metisa/` の中身を置きます。

1. `metisa/` の中身を、サーバーの公開フォルダに置きます。`index.cgi` に実行権限を付けます。
2. `config/config.example.json` を `config/config.json` にコピーして、設定を書きます。
3. ブラウザで公開 URL を開き、ログインします。

### 認証の設定（`config/config.json`）

どちらか、または両方を設定します。

| 認証 | 設定するキー |
|---|---|
| Google アカウント | `google_client_id`, `google_client_secret` |
| Microsoft Entra ID | `entra_tenant_id`（ディレクトリ（テナント）ID。GUID）, `entra_client_id`, `entra_client_secret` |

共通の設定です。

| キー | 内容 |
|---|---|
| `redirect_uri` | ログイン後に戻る URL（`https://<ドメイン>/index.cgi?action=callback`）。Google・Entra ID の両方に、同じ URL を登録します |
| `session_secret` | セッションの署名用の、32 文字以上のランダムな文字列 |
| `allowed_emails` | 利用を許可するメールアドレスの一覧。ここに無いアカウントは、ログインできても使えません |

- 両方を設定すると、ログイン前に「Google／Microsoft」を選ぶ画面が出ます。
- ユーザーはメールアドレスで区別します。同じメールなら、Google でも Entra ID でも同じユーザーです。
- Entra ID は、`email`、なければ `preferred_username`（UPN）をメールアドレスとして使います。UPN とメールが違う組織では、`allowed_emails` に UPN を入れてください。

認証なし版の設定（`"auth_mode": "none"`）を `config.json` に書くと、認証あり版のコードでも、認証なしで動かせます。

## 動作環境・技術

| 項目 | 使用技術 |
|---|---|
| バックエンド | Ruby（2.6 で動作する書き方。標準ライブラリのみ） |
| 実行方式 | CGI |
| フロントエンド | HTML / CSS / JavaScript |
| 認証 | Google OAuth 2.0／Microsoft Entra ID（OpenID Connect）／認証なし |
| データ保存 | ファイルベース（JSON） |
| コンテナ版 | Apache + CGI（Ruby 3.3）、amd64・arm64 |

## バージョンについて

日付でバージョンを表します（例：`20261214`）。Releases のイメージは、`metisa-<日付>-noauth-<CPU>.tar.gz` の名前で公開します。

## 開発状況

Metisa は、共同作業に必要な機能を統合するワークスペースを目指して、開発を続けています。

## ライセンス

Metisa は MIT License のもとで公開しています。詳細は [LICENSE](LICENSE) を参照してください。
