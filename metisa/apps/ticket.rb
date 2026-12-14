require 'cgi'
require 'json'
require 'net/http'
require 'openssl'
require 'securerandom'
require 'uri'
require 'date'

# frozen_string_literal: true
module TicketApp
  extend self
  BASE_DIR       = File.expand_path('..', File.dirname(__FILE__))
  DATA_DIR       = File.join(BASE_DIR, 'data', 'ticket')
  ISSUE_DIR      = File.join(DATA_DIR, 'issues')     # チケット: <KEY>-<番号>.json
  PROJECT_DIR    = File.join(DATA_DIR, 'projects')   # プロジェクト: <KEY>.json
  TRASH_DIR      = File.join(DATA_DIR, 'trash')
  LOCK_PATH      = File.join(DATA_DIR, '.lock')
  CONFIG_PATH    = File.join(BASE_DIR, 'config', 'config.json')
  NAME_RE        = /\A[A-Za-z0-9_\-]{1,50}\z/
  KEY_RE         = /\A[A-Z][A-Z0-9]{1,9}\z/
  MAX_BYTES      = 200_000      # 説明・コメント1件あたりの上限
  MAX_HISTORY    = 200          # 1チケットに残す更新履歴の数

  STATUSES   = [%w[todo 未着手], %w[doing 進行中], %w[review レビュー], %w[done 完了]].freeze
  TYPES      = [%w[task タスク #4bade8], %w[bug バグ #e5493a], %w[story ストーリー #63ba3c],
                %w[epic エピック #904ee2]].freeze
  PRIORITIES = [%w[highest 最高 #cd1317 ▲▲], %w[high 高 #e5493a ▲], %w[medium 中 #e97f33 ■],
                %w[low 低 #2a8735 ▼], %w[lowest 最低 #57a55a ▼▼]].freeze

  # ---------- 設定 ----------

  def config
    @config ||= JSON.parse(File.read(CONFIG_PATH, encoding: 'utf-8'))
  end

  # 署名鍵が短い／未設定だとセッションを偽造されるため、設定の不備は起動時に弾く
  def config_problem
    c = config
    return 'google_client_id / google_client_secret / redirect_uri を config.json に設定してください。' if
      %w[google_client_id google_client_secret redirect_uri].any? { |k| c[k].to_s.strip.empty? }
    return 'session_secret は32文字以上のランダムな文字列にしてください。' if c['session_secret'].to_s.length < 32
    nil
  rescue Errno::ENOENT, JSON::ParserError
    'config.json が見つからないか、JSONとして読めません。'
  end

  def allowed_emails
    Array(config['allowed_emails']).map { |e| e.to_s.strip.downcase }.reject(&:empty?)
  end

  def allowed?(email)
    Metisa::Auth.allowed?(email)
  end

  def current_email(cgi)
    Metisa::Auth.current_email(cgi)
  end

  # ---------- Cookie / レスポンス ----------

  def script_dir
    File.dirname(ENV.fetch('SCRIPT_NAME', '/'))
  end

  def script_path
    ENV.fetch('SCRIPT_NAME', '/')
  end

  # パーマリンクの土台URL（config.json の permalink_base。例: https://kawanoyuki.com/ticket/）
  # 未設定なら nil で、その場合は index.cgi?id=<ID> 形式になる
  def permalink_base
    b = config['ticket_permalink_base'].to_s.strip
    return nil unless b.match?(%r{\A(https?://|/)}i)
    b.end_with?('/') ? b : b + '/'
  end

  def doc_url(id)
    base = permalink_base
    base ? base + id : "#{script_path}?id=#{id}"
  end

  # <script> の中へ安全に埋め込める JSON 文字列にする
  def js_json(value)
    Metisa::Http.js_json(value)
  end

  def js_literal(value)
    Metisa::Http.js_literal(value)
  end

  def requested_id(cgi)
    id = cgi['id'].to_s
    valid_name?(id) ? id : ''
  end

  # プロジェクトのURL: /ticket/WEB（permalink_base 未設定なら index.cgi?p=WEB）
  def requested_project(cgi)
    key = cgi['p'].to_s.upcase
    key.match?(KEY_RE) ? key : ''
  end

  def project_url(key)
    base = permalink_base
    base ? base + key : "#{script_path}?p=#{key}"
  end


  def send_json(cgi, obj, status = nil, cookies = nil)
    Metisa::Http.send_json(cgi, obj, status, cookies)
  end

  def send_html(cgi, body, status = nil)
    Metisa::Http.send_html(cgi, body, status)
  end

  def send_redirect(cgi, location, cookies = [])
    Metisa::Http.send_redirect(cgi, location, cookies)
  end

  def html_message(title, body)
    Metisa::Http.html_message(title, body)
  end

  # ---------- ファイル保存 ----------

  def valid_name?(name)
    Metisa::Input.valid_name?(name)
  end

  def ensure_dirs
    [DATA_DIR, ISSUE_DIR, PROJECT_DIR, TRASH_DIR].each do |directory|
      Metisa::Storage.ensure_dir(directory)
    end
  end

  # 採番・更新の取り合いを防ぐ排他ロック
  def with_lock(&block)
    ensure_dirs
    Metisa::Storage.with_lock(LOCK_PATH, &block)
  end

  def read_json_file(path)
    Metisa::Storage.read_json(path)
  end

  # 共通ストレージで一時ファイル書き込み＋原子的な置き換えを行う
  def write_json_file(path, obj)
    Metisa::Storage.write_json(path, obj)
  end

  def project_path(key)
    File.join(PROJECT_DIR, "#{key}.json")
  end

  def issue_path(id)
    File.join(ISSUE_DIR, "#{id}.json")
  end

  def read_project(key)
    key.to_s.match?(KEY_RE) ? read_json_file(project_path(key)) : nil
  end

  def read_issue(id)
    valid_name?(id) ? read_json_file(issue_path(id)) : nil
  end

  def all_projects
    Dir.glob(File.join(PROJECT_DIR, '*.json')).map { |f| read_json_file(f) }.compact
       .select { |p| p['key'].to_s.match?(KEY_RE) }.sort_by { |p| p['key'] }
  end

  def all_issues
    Dir.glob(File.join(ISSUE_DIR, '*.json')).map { |f| read_json_file(f) }.compact
       .select { |i| valid_name?(i['id']) }
  end

  def clean_text(raw, max)
    Metisa::Input.line(raw, max)
  end

  # 本文系（説明・コメント）。改行は残す
  def clean_body(raw)
    Metisa::Input.body(raw)
  end

  def parse_labels(raw)
    Metisa::Input.tags(raw, max: 20, len: 30, split: /[,、\s]+/)   # 共通（lib/input.rb）。Wikiのタグと同じ整え方
  end

  def pick(list, value, default)
    list.map(&:first).include?(value.to_s) ? value.to_s : default
  end

  def fmt_time(t)
    Time.at(t.to_i).strftime('%Y-%m-%d %H:%M')
  end

  def parent_of(id)
    (read_issue(id) || {})['parent'].to_s
  end

  # pid が id 自身、または id の子孫なら true（親に指定すると循環してしまう）
  def descendant_or_self?(pid, id)
    cur = pid
    200.times do
      return true if cur == id
      cur = parent_of(cur)
      return false if cur.empty?
    end
    true
  end

  def valid_date?(s)
    return false unless s =~ /\A\d{4}-\d{2}-\d{2}\z/
    Date.strptime(s, '%Y-%m-%d')
    true
  rescue ArgumentError
    false
  end

  def issue_summary(i)
    { id: i['id'], project: i['project'], num: i['num'].to_i, title: i['title'].to_s, type: i['type'],
      status: i['status'], priority: i['priority'], assignee: i['assignee'].to_s, parent: i['parent'].to_s,
      labels: Array(i['labels']), start: i['start'].to_s, due: i['due'].to_s, updated: fmt_time(i['updated']) }
  end

  def issue_full(i)
    issue_summary(i).merge(
      description: i['description'].to_s, reporter: i['reporter'].to_s, created: fmt_time(i['created']),
      comments: Array(i['comments']).map { |c| { by: c['by'].to_s, at: fmt_time(c['at']), body: c['body'].to_s } }
    )
  end

  # POST は同一サイトからのリクエストのみ受け付ける（CSRF対策）。
  # ブラウザは POST に Origin を付けるので、ホストが一致しなければ拒否する。
  def same_origin?
    Metisa::Http.same_origin?
  end

  def post_only(cgi)
    Metisa::Http.post_only(cgi)
  end

  # 本文はbase64で受け取る（記号やタグを含むPOSTがWAF等に弾かれるのを避けるため）。平文のパラメータも受け付ける。
  def posted_text(cgi, name)
    params = cgi.params
    if params.key?("#{name}64")
      clean_body(cgi["#{name}64"].to_s.unpack1('m'))
    elsif params.key?(name)
      clean_body(cgi[name])
    end
  end

  # ---------- プロジェクト ----------

  def handle_project_save(cgi, email)
    return unless post_only(cgi)

    key  = cgi['key'].to_s.strip.upcase
    name = clean_text(cgi['name'], 100)
    desc = clean_text(cgi['desc'], 300)
    create = cgi['create'].to_s == '1'
    unless key.match?(KEY_RE)
      return send_json(cgi, { ok: false, error: 'キーは英大文字で始まる2〜10文字の英数字にしてください' }, 'BAD_REQUEST')
    end
    return send_json(cgi, { ok: false, error: 'プロジェクト名は必須です' }, 'BAD_REQUEST') if name.empty?

    res = with_lock do
      pj = read_project(key)
      if create && pj
        [{ ok: false, error: 'そのキーは既に使われています' }, 'BAD_REQUEST']
      elsif !create && !pj
        [{ ok: false, error: 'not found' }, 'NOT_FOUND']
      else
        pj ||= { 'key' => key, 'counter' => 0, 'created' => Time.now.to_i, 'by' => email }
        pj['name'] = name
        pj['desc'] = desc
        write_json_file(project_path(key), pj)
        [{ ok: true, key: key }, nil]
      end
    end
    send_json(cgi, res[0], res[1])
  end

  # ---------- チケット API ----------

  def handle_list(cgi, email)
    issues = all_issues
    counts = Hash.new { |h, k| h[k] = [0, 0] }
    issues.each do |i|
      counts[i['project']][1] += 1
      counts[i['project']][0] += 1 unless i['status'] == 'done'
    end
    projects = all_projects.map do |p|
      { key: p['key'], name: p['name'].to_s, desc: p['desc'].to_s, open: counts[p['key']][0], total: counts[p['key']][1] }
    end
    send_json(cgi, { ok: true, me: email, projects: projects, users: allowed_emails,
                     names: Hash[allowed_emails.map { |u| [u, Metisa::Users.display_name(u)] }],
                     issues: issues.map { |i| issue_summary(i) } })
  end

  def handle_load(cgi)
    issue = read_issue(cgi['id'].to_s)
    return send_json(cgi, { ok: false, error: 'not found' }, 'NOT_FOUND') unless issue
    send_json(cgi, { ok: true, issue: issue_full(issue) })
  end

  def handle_history(cgi)
    issue = read_issue(cgi['id'].to_s)
    return send_json(cgi, { ok: false, error: 'not found' }, 'NOT_FOUND') unless issue
    list = Array(issue['history']).reverse.map do |h|
      { by: h['by'].to_s, at: fmt_time(h['at']), note: h['note'].to_s, changes: Array(h['changes']) }
    end
    send_json(cgi, { ok: true, id: issue['id'], history: list })
  end

  # 被リンク（このチケットを参照しているページ・チケット）。共通の Metisa::Links で調べる
  def handle_backlinks(cgi)
    issue = read_issue(cgi['id'].to_s)
    return send_json(cgi, { ok: false, error: 'not found' }, 'NOT_FOUND') unless issue
    send_json(cgi, { ok: true, id: issue['id'], links: Metisa::Links.backlinks(:ticket, issue['id']) })
  end

  # 新規作成（id が空）または更新（指定された項目だけ変更）
  def handle_save(cgi, email)
    return unless post_only(cgi)

    params    = cgi.params
    id        = cgi['id'].to_s.strip
    new_issue = id.empty?
    desc      = posted_text(cgi, 'desc')
    if desc && desc.bytesize > MAX_BYTES
      return send_json(cgi, { ok: false, error: 'too large' }, 'BAD_REQUEST')
    end

    notices = []
    res = with_lock do
      now = Time.now.to_i
      if new_issue
        pj = read_project(cgi['project'].to_s.strip)
        next [{ ok: false, error: 'プロジェクトが見つかりません' }, 'BAD_REQUEST'] unless pj
        issue = { 'project' => pj['key'], 'title' => '', 'description' => '', 'type' => 'task', 'status' => 'todo',
                  'priority' => 'medium', 'assignee' => '', 'reporter' => email, 'labels' => [], 'parent' => '', 'start' => '', 'due' => '',
                  'created' => now, 'updated' => now, 'comments' => [], 'history' => [] }
      else
        issue = read_issue(id)
        next [{ ok: false, error: 'not found' }, 'NOT_FOUND'] unless issue
        issue['start'] ||= ''
        issue['due'] ||= ''
      end

      changes = []
      set = lambda do |f, v|
        old = issue[f]
        next if old == v
        big = f == 'description'   # 説明は長いので、変更の事実だけ履歴に残す
        changes << { 'f' => f, 'from' => (big ? nil : old), 'to' => (big ? nil : v) }
        issue[f] = v
      end

      if params.key?('title') || new_issue
        t = clean_text(cgi['title'], 200)
        next [{ ok: false, error: 'タイトルは必須です' }, 'BAD_REQUEST'] if t.empty?
        set.call('title', t)
      end
      set.call('description', desc) if desc
      set.call('type', pick(TYPES, cgi['type'], issue['type'])) if params.key?('type')
      set.call('status', pick(STATUSES, cgi['status'], issue['status'])) if params.key?('status')
      set.call('priority', pick(PRIORITIES, cgi['priority'], issue['priority'])) if params.key?('priority')
      if params.key?('assignee')
        a = cgi['assignee'].to_s.strip.downcase
        next [{ ok: false, error: '担当者に指定できないユーザーです' }, 'BAD_REQUEST'] unless a.empty? || allowed?(a)
        set.call('assignee', a)
      end
      set.call('labels', parse_labels(cgi['labels'])) if params.key?('labels')
      date_err = nil
      %w[start due].each do |f|
        next unless params.key?(f)
        v = cgi[f].to_s.strip
        if v.empty? || valid_date?(v)
          set.call(f, v)
        else
          date_err = '日付は YYYY-MM-DD の形式で指定してください'
        end
      end
      next [{ ok: false, error: date_err }, 'BAD_REQUEST'] if date_err
      if !issue['start'].to_s.empty? && !issue['due'].to_s.empty? && issue['start'] > issue['due']
        next [{ ok: false, error: '開始日は期限より前の日付にしてください' }, 'BAD_REQUEST']
      end
      if params.key?('parent')
        pid = cgi['parent'].to_s.strip
        unless pid.empty?
          par = read_issue(pid)
          next [{ ok: false, error: '親チケットが見つかりません' }, 'BAD_REQUEST'] unless par && par['project'] == issue['project']
          if !new_issue && descendant_or_self?(pid, issue['id'])
            next [{ ok: false, error: '自分自身や子孫は親にできません' }, 'BAD_REQUEST']
          end
        end
        set.call('parent', pid)
      end

      if new_issue
        pj['counter'] = pj['counter'].to_i + 1
        pj['counter'] += 1 while File.exist?(issue_path("#{pj['key']}-#{pj['counter']}"))
        issue['id']  = "#{pj['key']}-#{pj['counter']}"
        issue['num'] = pj['counter']
        issue['history'] << { 'by' => email, 'at' => now, 'note' => '作成', 'changes' => [] }
        write_json_file(project_path(pj['key']), pj)
      elsif changes.empty?
        next [{ ok: true, issue: issue_full(issue), unchanged: true }, nil]
      else
        issue['updated'] = now
        issue['history'] << { 'by' => email, 'at' => now, 'note' => '', 'changes' => changes }
        issue['history'] = issue['history'].last(MAX_HISTORY)
      end
      write_json_file(issue_path(issue['id']), issue)
      notices.concat(save_notices(issue, changes, new_issue, email))
      [{ ok: true, issue: issue_full(issue), created: new_issue }, nil]
    end
    fire_notices(notices)
    send_json(cgi, res[0], res[1])
  end

  # ---------- 通知（共通の通知サービスへ渡す） ----------

  def issue_url(id)
    "/ticket/#{id}"
  end

  # 保存内容から通知を組み立てる（ここでは送らない。ロックの外で fire_notices が送る）
  def save_notices(issue, changes, new_issue, actor)
    label = "#{issue['id']} #{issue['title']}"
    list = []
    assignee = issue['assignee'].to_s
    if new_issue
      list << { to: [assignee], type: 'ticket.assigned', title: "担当になりました: #{label}", body: '' } unless assignee.empty?
    else
      if changes.any? { |c| c['f'] == 'assignee' } && !assignee.empty?
        list << { to: [assignee], type: 'ticket.assigned', title: "担当になりました: #{label}", body: '' }
      end
      if (c = changes.find { |x| x['f'] == 'status' })
        names = Hash[STATUSES.map { |k, v| [k, v] }]
        list << { to: [issue['reporter'], assignee] + Metisa::Watches.watchers('ticket', issue['id']), type: 'ticket.status', title: "ステータスが変わりました: #{label}",
                  body: "#{names[c['from']] || c['from']} → #{names[c['to']] || c['to']}" }
      end
    end
    list.map { |n| n.merge(url: issue_url(issue['id']), actor: actor) }
  end

  def fire_notices(notices)
    notices.each do |n|
      Metisa::Notifications.notify_many(n[:to], type: n[:type], app: 'ticket', title: n[:title],
                                        body: n[:body], url: n[:url], actor: n[:actor])
    end
  rescue StandardError => e
    warn "[ticket] notify: #{e.class}: #{e.message}"
  end

  def handle_comment(cgi, email)
    return unless post_only(cgi)

    body = (posted_text(cgi, 'body') || '').strip
    return send_json(cgi, { ok: false, error: 'コメントが空です' }, 'BAD_REQUEST') if body.empty?
    return send_json(cgi, { ok: false, error: 'too large' }, 'BAD_REQUEST') if body.bytesize > MAX_BYTES

    notices = []
    res = with_lock do
      issue = read_issue(cgi['id'].to_s)
      next [{ ok: false, error: 'not found' }, 'NOT_FOUND'] unless issue
      now = Time.now.to_i
      issue['comments'] = Array(issue['comments']) << { 'by' => email, 'at' => now, 'body' => body }
      issue['updated'] = now
      write_json_file(issue_path(issue['id']), issue)
      # 担当者・報告者・これまでにコメントした人へ
      mentioned = Metisa::Users.mentions(body)
      if mentioned.any?
        notices << { to: mentioned, type: 'ticket.mention', title: "メンションされました: #{issue['id']} #{issue['title']}",
                     body: "#{Metisa::Users.display_name(email)}: #{body}", url: issue_url(issue['id']), actor: email }
      end
      people = [issue['assignee'], issue['reporter']] + Array(issue['comments']).map { |c| c['by'] } +
               Metisa::Watches.watchers('ticket', issue['id']) - mentioned
      notices << { to: people, type: 'ticket.comment', title: "コメントがありました: #{issue['id']} #{issue['title']}",
                   body: "#{Metisa::Users.display_name(email)}: #{body}", url: issue_url(issue['id']), actor: email }
      [{ ok: true, issue: issue_full(issue) }, nil]
    end
    fire_notices(notices)
    send_json(cgi, res[0], res[1])
  end

  # チケットを削除する。実ファイルは data/trash/ へ移すだけで、完全には消さない。
  # 子チケットは削除したチケットの親（無ければ最上位）へ繰り上げる。
  def handle_delete(cgi)
    return unless post_only(cgi)

    res = with_lock do
      id = cgi['id'].to_s
      issue = read_issue(id)
      next [{ ok: false, error: 'not found' }, 'NOT_FOUND'] unless issue

      grand = issue['parent'].to_s
      children = all_issues.select { |i| i['parent'].to_s == id }
      children.each do |c|
        c['parent'] = grand
        write_json_file(issue_path(c['id']), c)
      end
      Metisa::Trash.move(TRASH_DIR, issue_path(id), "#{id}.json")
      [{ ok: true, id: id, promoted: children.size }, nil]
    end
    send_json(cgi, res[0], res[1])
  end

  # ---------- 画面 ----------

  LOGIN_PAGE = <<~'HTML'
  <!DOCTYPE html>
  <html lang="ja">
  <head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>Ticket - ログイン</title>
  <style>
    body { margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center;
           font-family: -apple-system, "Hiragino Sans", "Noto Sans JP", sans-serif; background: #f2f3f5; }
    .box { background: #fff; padding: 36px 40px; border-radius: 8px; border: 1px solid #ddd; text-align: center; max-width: 360px; }
    h1 { margin: 0 0 8px; font-size: 22px; }
    p { color: #555; }
    a.btn { display: inline-block; margin-top: 16px; padding: 10px 18px; background: #fff; border: 1px solid #777;
            border-radius: 4px; color: #333; text-decoration: none; font-weight: bold; }
  </style>
  </head>
  <body>
  <div class="box">
    <h1>Ticket</h1>
    <p>Googleアカウントでログインしてください。</p>
    <a class="btn" href="{{LOGIN_URL}}">Googleでログイン</a>
  </div>
  </body>
  </html>
  HTML

  PAGE = <<~'HTML'
  <!DOCTYPE html>
  <html lang="ja">
  <head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>Ticket</title>
  <style>
    * { box-sizing: border-box; }
    [hidden] { display: none !important; }
    html, body { height: 100%; }
    body { margin: 0; display: flex; flex-direction: column; font-family: -apple-system, "Hiragino Sans", "Noto Sans JP", sans-serif; background: var(--m-page,#f2f3f5); color: #222; }

    /* 右からスライドして出るメニュー */
    #status.err { color: #c0392b; }

    .layout { flex: 1; min-height: 0; display: flex; position: relative; }

    /* サイドバー（チケット一覧） */
    #sidebar { flex: none; width: 280px; background: var(--m-surface,#fff); border-right: 1px solid var(--m-line,#ddd); display: flex; flex-direction: column; min-height: 0; }
    body.side-closed #sidebar { display: none; }
    .side-head { padding: 10px; border-bottom: 1px solid var(--m-line,#eee); display: flex; flex-direction: column; gap: 6px; }
    .side-head .row { display: flex; gap: 6px; }
    .side-head select, .side-head input { flex: 1; min-width: 0; font: inherit; font-size: 14px; padding: 6px 9px; border: 1px solid #bbb; border-radius: 4px; background: #fff; }
    .side-head button { font: inherit; font-size: 14px; padding: 4px 9px; border: 1px solid #bbb; border-radius: 4px; background: #fafafa; cursor: pointer; }
    #doclist { list-style: none; margin: 0; padding: 0; overflow-y: auto; flex: 1; }
    #doclist li { display: flex; align-items: stretch; }
    #doclist li button.doc { flex: 1; min-width: 0; display: block; text-align: left; font: inherit; background: transparent; border: 0; border-bottom: 1px solid #f0f0f0; padding: 8px 10px; cursor: pointer; }
    #doclist li button.doc:hover { background: var(--m-page,#f3f6fd); }
    #doclist li button.doc.active { background: var(--m-ac-bg,#e3ecff); }
    #doclist li .tog, #doclist li .tog-space { flex: none; width: 26px; padding: 0; border: 0; border-bottom: 1px solid #f0f0f0; background: transparent; color: #666; font-size: 11px; }
    #doclist li .tog { cursor: pointer; }
    #doclist li .tog:hover { background: var(--m-page,#f3f6fd); }
    .doc .t { display: block; font-size: 14px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .doc .d { display: block; font-size: 11px; color: #888; font-weight: normal; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .empty { padding: 14px 12px; color: #888; font-size: 13px; }

    main { flex: 1; min-width: 0; overflow-y: auto; }
    .bar { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; padding: 8px 14px; background: var(--m-surface,#fff); border-bottom: 1px solid var(--m-line,#ddd); position: sticky; top: 0; z-index: 5; }
    .bar button, .bar select { font: inherit; font-size: 14px; padding: 5px 9px; border: 1px solid #bbb; border-radius: 4px; background: #fafafa; cursor: pointer; }
    .bar button:hover { background: #eee; }
    .bar .primary, .act.primary { background: var(--m-ac,#2f6fed); color: #fff; border-color: var(--m-ac,#2f6fed); }
    .bar .primary:hover { background: var(--m-ac-dk,#1f5fdd); }
    .bar .danger { color: #b3261e; border-color: #e0a8a4; }
    .bar .danger:hover { background: #fdeceb; }
    .bar button:disabled { opacity: .45; cursor: default; }
    .bar button.on { background: var(--m-ac-bg,#e3ecff); border-color: var(--m-ac,#2f6fed); color: var(--m-ac-tx,#1a5fd1); font-weight: bold; }
    .bar .sep { width: 1px; height: 22px; background: #ccc; margin: 0 4px; }
    .bar .grow { flex: 1; }
    .bar .doctitle { font-size: 14px; color: #333; }
    .crumbs { display: flex; flex-wrap: wrap; align-items: center; gap: 2px 6px; padding: 5px 14px; background: var(--m-surface,#f7f8fa); border-bottom: 1px solid var(--m-line,#ddd); font-size: 13px; color: #555; }
    .crumbs button { font: inherit; border: 0; background: transparent; color: var(--m-ac-tx,#1a5fd1); cursor: pointer; padding: 0; text-decoration: underline; max-width: 220px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .crumbs .cur { color: #222; font-weight: bold; }

    /* ボード */
    #board { display: grid; grid-template-columns: repeat(4, minmax(220px, 1fr)); gap: 12px; padding: 14px; align-items: start; overflow-x: auto; }
    .col { background: #e9ebef; border-radius: 6px; padding: 8px; min-height: 120px; }
    .col h3 { margin: 4px 6px 8px; font-size: 12px; color: #5e6c84; text-transform: uppercase; }
    .col .cnt { background: #d6d9df; border-radius: 10px; padding: 0 7px; margin-left: 4px; }
    .col.over { background: var(--m-ac-bd,#d9e6ff); }
    .cards { min-height: 60px; }
    .card { background: #fff; border-radius: 4px; box-shadow: 0 1px 1px rgba(9,30,66,.25); padding: 8px 10px; margin-bottom: 8px; cursor: pointer; }
    .card.drag { opacity: .4; }
    .card .ct { display: block; margin-bottom: 6px; font-size: 14px; word-break: break-word; }
    .meta { display: flex; align-items: center; gap: 8px; font-size: 12px; color: #5e6c84; }
    .meta .grow { flex: 1; }
    .tp { display: inline-block; width: 14px; height: 14px; border-radius: 3px; flex: none; }
    .av { display: inline-flex; width: 22px; height: 22px; border-radius: 50%; background: var(--m-ac,#2f6fed); color: #fff; align-items: center; justify-content: center; font-size: 11px; font-weight: bold; }
    .av.none { background: #c1c7d0; }
    code { background: #f1f3f6; padding: 0 4px; border-radius: 3px; font-size: 12px; }

    /* 一覧 */
    #listview { padding: 14px; overflow-x: auto; }
    #recentlist { padding: 4px 14px 14px; overflow-y: auto; }
    #listview table { width: 100%; border-collapse: collapse; background: #fff; border: 1px solid #ddd; border-radius: 6px; }
    #listview th, #listview td { text-align: left; padding: 8px 10px; border-bottom: 1px solid #eee; font-size: 14px; vertical-align: middle; }
    #listview th { font-size: 12px; color: #6b778c; background: #f7f8fa; }
    #listview tbody tr { cursor: pointer; }
    #listview tbody tr:hover { background: var(--m-page,#f3f6fd); }
    .lz { display: inline-block; border-radius: 3px; padding: 0 6px; font-size: 11px; font-weight: bold; background: #dfe1e6; color: #42526e; }
    .lz.doing { background: var(--m-ac-bd,#deebff); color: #0747a6; } .lz.review { background: #eae6ff; color: #403294; } .lz.done { background: #e3fcef; color: #006644; }
    .none-msg { padding: 24px 14px; color: #888; }
    .due { font-size: 11px; color: #5e6c84; } .due.over { color: #bf2600; font-weight: bold; }
    #tlctl { display: inline-flex; gap: 4px; }
    /* ツールバー：普通は「View」ボタンと今の表示の要約だけ。マウスを乗せる（またはタップ）と、切り替え・絞り込みのメニューが開く */
    .bar.viewbar { position: sticky; top: 0; z-index: 15; height: 0; margin-bottom: 36px; padding: 0; border: 0; background: none; overflow: visible; }   /* 高さ0：スクロールしても、右上に付いてくる */
    .vwrap { position: absolute; top: 4px; right: 12px; }
    .vpanel { position: absolute; z-index: 20; top: 100%; right: 0; margin-top: 4px; min-width: 260px; max-width: calc(100vw - 28px); padding: 10px; display: flex; flex-direction: column; gap: 8px;
      background: #fff; border: 1px solid #dcdfe3; border-radius: 10px; box-shadow: 0 8px 24px rgba(20,24,32,.18); }
    .vpanel[hidden] { display: none; }
    .vpanel .vrow { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; justify-content: flex-end; }
    .bar .vbtn { font-weight: bold; padding: 3px 12px; background: #fff; box-shadow: 0 1px 4px rgba(0,0,0,.16); }
    .bar .vbtn[aria-expanded="true"] { background: var(--m-ac-bg,#e3ecff); border-color: var(--m-ac,#2f6fed); }

    /* タイムライン（ガントチャート） */
    #gantt { --lw: 250px; margin: 14px; background: #fff; border: 1px solid #ddd; border-radius: 6px; overflow: auto; max-height: calc(100vh - 150px); position: relative; }
    .gt { position: relative; }
    .gt-head { position: sticky; top: 0; z-index: 4; display: flex; background: #f7f8fa; border-bottom: 1px solid #ddd; }
    .gt-corner { position: sticky; left: 0; z-index: 5; flex: none; width: var(--lw); background: #f7f8fa; border-right: 1px solid #ddd; font-size: 12px; color: #6b778c; padding: 6px 10px; display: flex; align-items: flex-end; }
    .gt-scale { position: relative; flex: none; height: 44px; }
    .gt-scale .mo { position: absolute; top: 0; height: 22px; border-left: 1px solid #ddd; font-size: 12px; font-weight: bold; color: #42526e; padding: 0 0 0 6px; white-space: nowrap; overflow: clip; box-sizing: border-box; }
    /* 年月の見出しは、横にスクロールしても、チケット列の右隣に貼り付いて残る（年が見えなくならない） */
    .gt-scale .mo .mol { position: sticky; left: calc(var(--lw) + 6px); display: inline-block; padding: 3px 0; }
    .gt-scale .dy { position: absolute; top: 22px; height: 22px; font-size: 10px; color: #6b778c; text-align: center; line-height: 22px; border-left: 1px solid #eee; box-sizing: border-box; overflow: hidden; }
    .gt-scale .dy.we { background: #eef0f3; } .gt-scale .dy.td { background: #ffebe6; color: #bf2600; font-weight: bold; }
    .gt-row { display: flex; height: 32px; border-bottom: 1px solid #f0f0f0; }
    .gt-row:hover .gt-label, .gt-row:hover .gt-track { background-color: var(--m-page,#f3f6fd); }
    .gt-label { position: sticky; left: 0; z-index: 3; flex: none; width: var(--lw); background: #fff; border-right: 1px solid #ddd; display: flex; align-items: center; gap: 6px; padding: 0 8px; font-size: 13px; overflow: hidden; cursor: pointer; box-sizing: border-box; }
    .gt-label .tt { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; min-width: 0; }
    .gt-label code { flex: none; }
    .gt-track { position: relative; flex: none; background-image: linear-gradient(to right, rgba(0,0,0,.05) 1px, transparent 1px); }
    .gt-we { position: absolute; top: 0; bottom: 0; background: rgba(9,30,66,.04); pointer-events: none; }
    .gt-today { position: absolute; top: 0; bottom: 0; width: 2px; background: #de350b; opacity: .6; z-index: 2; pointer-events: none; }
    .gt-bar { position: absolute; top: 6px; height: 20px; border-radius: 4px; background: #4c9aff; color: #fff; font-size: 11px; line-height: 20px; padding: 0 8px; overflow: hidden; white-space: nowrap; cursor: grab; box-sizing: border-box; z-index: 1; touch-action: none; user-select: none; }
    .gt-bar.doing { background: var(--m-ac,#2f6fed); } .gt-bar.review { background: #6554c0; } .gt-bar.done { background: #36b37e; } .gt-bar.todo { background: #8993a4; }
    .gt-bar.over { background: #de350b; }
    .gt-bar.dragging { opacity: .8; cursor: grabbing; box-shadow: 0 2px 6px rgba(0,0,0,.3); z-index: 3; }
    .gt-bar .hl, .gt-bar .hr { position: absolute; top: 0; bottom: 0; width: 8px; cursor: ew-resize; }
    .gt-bar .hl { left: 0; } .gt-bar .hr { right: 0; }
    .gt-undated { position: absolute; top: 6px; height: 20px; left: 8px; font-size: 11px; color: #97a0af; cursor: pointer; line-height: 20px; white-space: nowrap; }
    .gt-undated:hover { color: var(--m-ac-tx,#1a5fd1); }

    /* 詳細 */
    .issue-wrap { display: grid; grid-template-columns: minmax(0, 1fr) 290px; gap: 16px; max-width: 1100px; margin: 18px auto; padding: 0 14px; align-items: start; }
    .paper { position: relative; background: #fff; border: 1px solid #ddd; border-radius: 6px; padding: 22px 28px; min-height: 60vh; }
    .paper #vTitle, .paper #eTitle { padding-right: 150px; }
    /* チケットのメニュー：タイトルの横に浮かせる（Wikiと同じ） */
    .pagetools { position: absolute; top: 18px; right: 22px; z-index: 4; display: flex; align-items: center; gap: 6px; }
    .pagetools > button { height: 32px; padding: 0 14px; border: 1px solid #cfd3d8; border-radius: 16px; background: #fff; color: #333; font: inherit; font-size: 13px; line-height: 1; cursor: pointer; box-shadow: 0 1px 4px rgba(0,0,0,.14); }
    .pagetools > button:hover { background: #f2f3f5; }
    .pagetools > button.primary { background: var(--m-ac,#2f6fed); border-color: var(--m-ac,#2f6fed); color: #fff; font-weight: 700; }
    .pagetools > button.primary:hover { background: var(--m-ac-dk,#2760d3); }
    .pagetools > .pt-menu { width: 32px; padding: 0 0 5px; font-size: 20px; }
    .pagemenu { position: absolute; top: 38px; right: 0; min-width: 210px; padding: 6px; background: #fff; border: 1px solid #dcdfe3; border-radius: 10px; box-shadow: 0 8px 24px rgba(20,24,32,.18); }
    .pagemenu[hidden] { display: none; }
    .pm-item { display: block; width: 100%; padding: 8px 12px; border: 0; border-radius: 7px; background: transparent; color: #25282d; font: inherit; font-size: 13px; text-align: left; cursor: pointer; white-space: nowrap; }
    .pm-item:hover:not(:disabled), .pm-item:focus-visible { background: #f2f3f5; outline: none; }
    .pm-item:disabled { opacity: .4; cursor: default; }
    .pm-item.danger { color: #b3261e; }
    .pm-item.danger:hover:not(:disabled) { background: #fdeceb; }
    .pm-info { margin-top: 4px; padding: 8px 12px 4px; border-top: 1px solid #eceef0; font-size: 11px; color: #7a828c; }
    #pageMenu #metisa-watch-slot { display: block; }
    #pageMenu #metisa-watch-slot:not(:has(> #metisa-watch:not([hidden]))) { display: none; }
    #pageMenu .metisa-watch { display: block; width: 100%; height: auto; margin: 0; padding: 8px 12px; border: 0; border-radius: 7px; background: transparent; color: #25282d; font-size: 13px; font-weight: 400; text-align: left; }
    #pageMenu .metisa-watch:hover { background: #f2f3f5; }
    #pageMenu .metisa-watch.is-on { background: var(--m-ac-bg,#eef2fb); color: var(--m-ac-tx,#2f6fed); font-weight: 700; }
    .paper h1 { margin: 0 0 14px; font-size: 1.6em; line-height: 1.3; word-break: break-word; }
    .paper h3 { margin: 22px 0 8px; font-size: 14px; color: #5e6c84; }
    .paper input[type=text], .paper textarea, .fields input, .fields select, #cBody, .dlg input { width: 100%; font: inherit; font-size: 14px; padding: 7px 9px; border: 1px solid #bbb; border-radius: 4px; background: #fff; }
    #eTitle { font-size: 1.3em; font-weight: bold; margin-bottom: 12px; }
    #eDesc { min-height: 260px; line-height: 1.7; resize: vertical; }
    #cBody { min-height: 70px; resize: vertical; }
    .desc { white-space: pre-wrap; word-break: break-word; line-height: 1.8; min-height: 40px; }
    .desc a, .cmb a, .xref { color: var(--m-ac-tx,#1a5fd1); text-decoration: underline; cursor: pointer; }
    .placeholder { color: #999; }
    .fields { background: #fff; border: 1px solid #ddd; border-radius: 6px; padding: 14px 16px; }
    .fields label { display: block; font-size: 12px; font-weight: bold; color: #6b778c; margin: 10px 0 3px; }
    .fields label:first-child { margin-top: 0; }
    .fields .info { margin-top: 14px; font-size: 12px; color: #888; line-height: 1.7; }
    .cm { border-top: 1px solid #eee; padding: 10px 0; }
    .cmh { font-size: 12px; color: #888; } .cmh b { color: #333; }
    .cmb { white-space: pre-wrap; word-break: break-word; line-height: 1.7; margin-top: 3px; }
    .kidlist { list-style: none; margin: 0; padding: 0; }
    .kidlist button { font: inherit; border: 0; background: transparent; cursor: pointer; padding: 3px 0; text-align: left; color: var(--m-ac-tx,#1a5fd1); }
    .badge { display: inline-block; font-size: 11px; padding: 1px 8px; border-radius: 10px; margin-left: 6px; background: var(--m-ac-bg,#e3ecff); color: var(--m-ac-tx,#1a5fd1); vertical-align: 1px; }
    body.mode-edit .badge { background: #fff1d6; color: #9a5b00; }
    body.mode-view .edit-only { display: none !important; }
    body.mode-edit .view-only { display: none !important; }
    body.mode-edit .paper { border-color: #f0c36d; }

    /* ダイアログ */
    .dlg { position: fixed; inset: 0; z-index: 40; background: rgba(0,0,0,.35); display: flex; align-items: center; justify-content: center; padding: 16px; }
    .dlg-box { background: #fff; width: 520px; max-width: 100%; max-height: 82vh; border-radius: 8px; display: flex; flex-direction: column; padding: 16px; gap: 10px; }
    .dlg-box .t { font-weight: bold; }
    .dlg-box label { font-size: 12px; font-weight: bold; color: #6b778c; }
    .dlg-actions { display: flex; gap: 8px; justify-content: flex-end; }
    .act { font: inherit; font-size: 14px; padding: 5px 12px; border: 1px solid #bbb; border-radius: 4px; background: #fafafa; cursor: pointer; }
    #histlist { overflow-y: auto; border: 1px solid #eee; border-radius: 4px; min-height: 80px; }
    .he { padding: 8px 12px; border-bottom: 1px solid #f0f0f0; font-size: 13px; }
    .he .w { color: #888; font-size: 12px; } .he .c { margin-top: 2px; }

    @media (max-width: 720px) {
      #gantt { --lw: 150px; margin: 8px; }
      .gt-label code { display: none; }
      #sidebar { position: absolute; z-index: 20; top: 0; bottom: 0; left: 0; box-shadow: 2px 0 10px rgba(0,0,0,.2); }
      .issue-wrap { grid-template-columns: 1fr; }
      .paper { padding: 16px; }
      .pagetools { top: 12px; right: 12px; }
      .paper #vTitle, .paper #eTitle { padding-right: 110px; }
      /* ヘッダーは1行に保ち、通知は画面下に出す */
      #status { position: fixed; left: 12px; right: 12px; bottom: 14px; z-index: 70; padding: 8px 12px; border-radius: 6px; text-align: center;
        background: #2f3640; color: #fff; box-shadow: 0 2px 10px rgba(0,0,0,.25); pointer-events: none; }
      #status:empty { display: none; }
      #status.err { background: #b3261e; color: #fff; }
      #listview table { min-width: 560px; }
      #board { grid-template-columns: repeat(4, 78vw); }
    }
  </style>
  </head>
  <body class="mode-view">


  <div class="layout">
    <aside id="sidebar">
      <div class="side-head">
        <div class="row">
          <select id="projSel" aria-label="プロジェクト"></select>
          <button id="projNew" title="プロジェクトを作成">＋</button>
          <button id="projEdit" title="このプロジェクトを編集">✎</button>
        </div>
        <input id="filter" type="search" placeholder="ID・タイトル・ラベルで絞り込み">
      </div>
      <ul id="doclist"></ul>
    </aside>

    <main id="main">
      <section id="home">
        <div class="bar viewbar">
          <div class="vwrap" id="vwrap">
            <button type="button" id="viewBtn" class="vbtn" aria-haspopup="true" aria-expanded="false" title="表示の切り替え・絞り込み">View ▾</button>
            <div id="vpanel" class="vpanel" hidden>
              <div class="vrow">
                <button id="vBoard">ボード</button>
                <button id="vList">一覧</button>
                <button id="vTimeline">タイムライン</button>
                <button id="vRecent">最近の更新</button>
                <span id="tlctl" hidden>
                  <select id="zoomSel" title="タイムラインの表示単位" aria-label="表示単位"><option value="day">日</option><option value="week">週</option><option value="month">月</option><option value="year">年</option></select>
                  <button id="tlToday">今日</button>
                </span>
              </div>
              <div class="vrow">
                <select id="fAssignee" aria-label="担当者"></select>
                <select id="fType" aria-label="種別"></select>
                <select id="fPrio" aria-label="優先度"></select>
                <select id="fStatus" aria-label="ステータス"></select>
              </div>
            </div>
          </div>
        </div>
        <div id="board"></div>
        <div id="listview" hidden></div>
        <div id="gantt" hidden></div>
        <div id="recentlist" hidden></div>
      </section>

      <section id="detail" hidden>
        <div class="bar">
          <button id="backBtn">← 一覧へ</button>
          <span class="doctitle"><strong id="dId"></strong><span id="modebadge" class="badge" hidden></span></span>
          <button id="saveBtn" class="primary edit-only">保存 (Ctrl+S)</button>
          <button id="saveView" class="edit-only">保存して閲覧</button>
          <button id="cancelEdit" class="edit-only">破棄して閲覧</button>
        </div>
        <div id="crumbs" class="crumbs" hidden></div>
        <div class="issue-wrap">
          <article class="paper">
            <div id="pagetools" class="pagetools">
              <button id="editBtn" class="primary view-only" title="このチケットを編集する">編集</button>
              <button id="pageMenuBtn" class="pt-menu" type="button" title="チケットのメニュー" aria-label="チケットのメニュー" aria-haspopup="menu" aria-expanded="false">⋯</button>
              <div id="pageMenu" class="pagemenu" role="menu" aria-label="チケットのメニュー" hidden>
                <div class="pm-slot"><span id="metisa-watch-slot"></span></div>
                <button id="childBtn" class="pm-item view-only" role="menuitem" title="このチケットの下に子チケットを作る">子チケットを作成</button>
                <button id="histBtn" class="pm-item" role="menuitem">履歴</button>
                <button id="blBtn" class="pm-item" role="menuitem" title="このチケットを参照しているページ・チケットの一覧">被リンク</button>
                <button id="copyLink" class="pm-item" role="menuitem">🔗 リンクをコピー</button>
                <button id="delBtn" class="pm-item danger view-only" role="menuitem">削除</button>
                <div class="pm-info"><span id="pmId"></span></div>
              </div>
            </div>
            <h1 id="vTitle" class="view-only"></h1>
            <input id="eTitle" class="edit-only" type="text" maxlength="200" placeholder="タイトル">
            <div id="vDesc" class="desc view-only"></div>
            <textarea id="eDesc" class="edit-only" placeholder="説明（URLは自動でリンクになります。KEY-12 のようなIDは、そのチケットへのリンクになります）"></textarea>
            <div id="kidsBox" hidden><h3>子チケット</h3><ul id="kidList" class="kidlist"></ul></div>
            <div id="cmBox">
              <h3>コメント</h3>
              <div id="comments"></div>
              <textarea id="cBody" placeholder="コメントを書く"></textarea>
              <p><button id="cSend" class="act primary">コメントする</button></p>
            </div>
          </article>
          <aside class="fields">
            <label for="fStatusSel">ステータス</label><select id="fStatusSel"></select>
            <label for="fTypeSel">種別</label><select id="fTypeSel"></select>
            <label for="fPrioSel">優先度</label><select id="fPrioSel"></select>
            <label for="fAssSel">担当者</label><select id="fAssSel"></select>
            <label for="fLabels">ラベル（カンマ区切り）</label><input id="fLabels" type="text">
            <label for="fStart">開始日</label><input id="fStart" type="date">
            <label for="fDue">期限</label><input id="fDue" type="date">
            <label for="fParentSel">親チケット</label><select id="fParentSel"></select>
            <div id="info" class="info"></div>
          </aside>
        </div>
      </section>
    </main>
  </div>

  <div id="projdlg" class="dlg" hidden>
    <div class="dlg-box" role="dialog" aria-label="プロジェクト">
      <div class="t" id="projTitle">プロジェクトを作成</div>
      <label for="pKey">キー（英大文字で始まる2〜10文字。チケット番号の接頭辞になります）</label>
      <input id="pKey" type="text" maxlength="10" placeholder="WEB">
      <label for="pName">名前</label><input id="pName" type="text" maxlength="100">
      <label for="pDesc">説明</label><input id="pDesc" type="text" maxlength="300">
      <div class="dlg-actions"><button class="act" id="pCancel">キャンセル</button><button class="act primary" id="pSave">保存</button></div>
    </div>
  </div>

  <div id="histdlg" class="dlg" hidden>
    <div class="dlg-box" role="dialog" aria-label="更新履歴" style="width:640px">
      <div class="t" id="histTitle">更新履歴</div>
      <div id="histlist"></div>
      <div class="dlg-actions"><button class="act" id="histClose">閉じる</button></div>
    </div>
  </div>

  <script>
  (() => {
    const $ = id => document.getElementById(id);
    const ep = {{SCRIPT_JS}};          // index.cgi のパス（API の送信先）
    const PERMA_BASE = {{PERMA_JS}};   // パーマリンクの土台URL（空なら ?id= 形式）
    const INITIAL_ID = {{ID_JS}};      // URL で指定されたチケットID
    const INITIAL_PROJECT = {{PROJECT_JS}};   // URL で指定されたプロジェクトキー（/ticket/WEB）
    const ME = {{EMAIL_JS}};
    const META = {{META_JS}};          // { statuses: [[key,label]], types: [[key,label,color]], priorities: [[key,label,color,mark]] }
    const NAME_RE = /^[A-Za-z0-9_-]{1,50}$/;
    const ID_RE = /^[A-Z][A-Z0-9]{1,9}-[0-9]+$/;
    const KEY_RE = /^[A-Z][A-Z0-9]{1,9}$/;
    const statusEl = $('status');
    const filterEl = $('filter');
    // サイドバー上部の「絞り込み（✕）＋⋯メニュー」は、全アプリ共通の部品（lib/ui.rb の MetisaUI.sideTools）
    const sideTools = MetisaUI.sideTools({
      input: filterEl, menuTitle: 'メニュー（並び順）',
      sort: { key: 'ticket_sort', def: 'num', modes: [['num', '番号順', 'キーの新しい番号を上に'], ['updated', '更新日順', '更新が新しいチケットを上に']] },
      onSort: () => { indexIssues(); renderList(); }
    });
    const listEl = $('doclist');

    let state = { projects: [], users: [], names: {}, issues: [] };
    let byId = new Map();     // id -> チケット（一覧用の要約）
    let kids = new Map();     // 親ID（最上位は ''）-> 子の配列
    let project = '';         // 選択中のプロジェクトキー（空ならすべて）
    let view = 'board';       // 'board' | 'list' | 'timeline' | 'recent'
    let zoom = 'week';        // 'day' | 'week' | 'month' | 'year'
    let cur = null;           // 開いているチケット（新規なら id が空の下書き）
    let mode = 'view';        // 'view' | 'edit'
    let dirty = false;
    let saving = false;
    let projMode = 'new';
    try { project = localStorage.getItem('ticket_project') || ''; view = localStorage.getItem('ticket_view') || 'board'; zoom = localStorage.getItem('ticket_zoom') || 'week'; } catch (_) {}
    if (!['day', 'week', 'month', 'year'].includes(zoom)) zoom = 'week';
    const COLLAPSE_KEY = 'ticket_collapsed';
    let collapsed = new Set();
    try { collapsed = new Set(JSON.parse(localStorage.getItem(COLLAPSE_KEY) || '[]')); } catch (_) {}
    const store = (k, v) => { try { localStorage.setItem(k, v); } catch (_) {} };

    const msg = MetisaUI.statusMsg(statusEl, { clearText: true });   // 共通（lib/ui.rb）

    const el = (tag, props = {}, ...kids_) => {
      const e = document.createElement(tag);
      for (const [k, v] of Object.entries(props)) {
        if (k === 'class') e.className = v;
        else if (k === 'text') e.textContent = v;
        else if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
        else if (v !== false && v != null) e.setAttribute(k, v === true ? '' : v);
      }
      for (const c of kids_.flat()) if (c != null) e.append(c);
      return e;
    };
    const entry = (list, k) => list.find(x => x[0] === k) || list[0];
    const label = (list, k) => { const e = list.find(x => x[0] === k); return e ? e[1] : k; };
    const shortName = e => (e ? ((state.names && state.names[e]) || e.split('@')[0]) : '未割当');
    const avatar = e => el('span', { class: 'av' + (e ? '' : ' none'), title: shortName(e), text: e ? shortName(e)[0].toUpperCase() : '?' });
    const typeDot = t => el('span', { class: 'tp', style: 'background:' + entry(META.types, t)[2], title: label(META.types, t) });
    const prioMark = p => { const e = entry(META.priorities, p); return el('span', { style: 'color:' + e[2] + ';font-size:12px', title: '優先度: ' + e[1], text: e[3] }); };

    // ---------- 通信 ----------

    // サーバーがJSON以外（エラーページ等）を返した場合に、原因が分かる内容を表示する
    function readJson(r) { return window.MetisaUI.readJson(r); }   // 共通（lib/ui.rb）
    // UTF-8 の文字列を base64 に変換
    function toBase64(str) {
      const bytes = new TextEncoder().encode(str);
      let bin = '';
      for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
      return btoa(bin);
    }
    async function api(action, params = {}, post = false) {
      const url = ep + '?action=' + action + (post ? '' : '&' + new URLSearchParams(params));
      const r = await fetch(url, post ? { method: 'POST', body: new URLSearchParams(params) } : {});
      if (r.status === 401) { location.reload(); throw new Error('ログインが必要です'); }
      const j = await readJson(r);
      if (!r.ok || j.ok === false) throw new Error(j.error || r.status);
      return j;
    }

    // ---------- 一覧データ ----------

    const byNumDesc = (a, b) => (a.project === b.project ? b.num - a.num : a.project.localeCompare(b.project));
    const byUpdatedDesc = (a, b) => (a.project === b.project ? String(b.updated).localeCompare(String(a.updated)) || b.num - a.num : a.project.localeCompare(b.project));
    const sideCmp = () => (sideTools.getSort() === 'updated' ? byUpdatedDesc : byNumDesc);   // サイドバーの並び

    function indexIssues() {
      byId = new Map(state.issues.map(i => [i.id, i]));
      for (const i of state.issues) {
        const p = byId.get(i.parent);
        if (!(p && p.id !== i.id && p.project === i.project)) i.parent = '';
      }
      // 親をたどっても最上位に着かない（循環）場合は、一覧から消えないよう最上位に戻す
      for (const i of state.issues) {
        let c = i.parent, n = 0;
        while (c && n++ <= state.issues.length) c = byId.get(c).parent;
        if (c) i.parent = '';
      }
      kids = new Map();
      for (const i of state.issues) {
        if (!kids.has(i.parent)) kids.set(i.parent, []);
        kids.get(i.parent).push(i);
      }
      for (const arr of kids.values()) arr.sort(sideCmp());
    }

    function descendantIds(id) {
      const set = new Set(), stack = [id];
      while (stack.length) for (const k of kids.get(stack.pop()) || []) if (!set.has(k.id)) { set.add(k.id); stack.push(k.id); }
      return set;
    }

    async function refresh() {
      state = await api('list');
      indexIssues();
      if (project && !state.projects.some(p => p.key === project)) project = '';
      renderProjects();
      renderFilters();
      renderList();
      renderHome();
    }

    const inProject = i => !project || i.project === project;
    const textMatch = i => {
      const q = filterEl.value.trim().toLowerCase();
      return !q || (i.id + ' ' + i.title + ' ' + (i.labels || []).join(' ')).toLowerCase().includes(q);
    };
    const fieldMatch = i => {
      const a = $('fAssignee').value, t = $('fType').value, p = $('fPrio').value, st = $('fStatus').value;
      return (!a || (a === '__me' ? i.assignee === ME : a === '__none' ? !i.assignee : i.assignee === a))
        && (!t || i.type === t) && (!p || i.priority === p)
        && (!st || (st === '__open' ? i.status !== 'done' : i.status === st));
    };

    // ---------- 画面の部品（サイドバー・フィルタ） ----------

    function renderProjects() {
      const sel = $('projSel');
      sel.replaceChildren(el('option', { value: '', text: 'すべてのプロジェクト' }),
        ...state.projects.map(p => el('option', { value: p.key, text: `${p.key}　${p.name}（未完了 ${p.open}）` })));
      sel.value = project;
      $('projEdit').disabled = !project;
      if (!cur) document.title = homeTitle();
    }

    function renderFilters() {
      const keep = [$('fAssignee').value, $('fType').value, $('fPrio').value, $('fStatus').value];
      const opt = (v, t) => el('option', { value: v, text: t });
      $('fAssignee').replaceChildren(opt('', '担当：全員'), opt('__me', '自分'), opt('__none', '未割当'),
        ...state.users.map(u => opt(u, shortName(u))));
      $('fType').replaceChildren(opt('', '種別：すべて'), ...META.types.map(t => opt(t[0], t[1])));
      $('fPrio').replaceChildren(opt('', '優先度：すべて'), ...META.priorities.map(p => opt(p[0], p[1])));
      $('fStatus').replaceChildren(opt('', 'ステータス：すべて'), opt('__open', '未完了（完了以外）'), ...META.statuses.map(t => opt(t[0], t[1])));
      $('fAssignee').value = keep[0]; $('fType').value = keep[1]; $('fPrio').value = keep[2]; $('fStatus').value = keep[3];
    }

    function makeRow(i, depth, flat) {
      const li = el('li');
      const n = (kids.get(i.id) || []).length;
      if (!flat) {
        li.style.paddingLeft = (depth * 14) + 'px';
        if (n) {
          const closed = collapsed.has(i.id);
          li.append(el('button', { class: 'tog', 'data-toggle': i.id, title: closed ? '子チケットを表示' : '子チケットを隠す', text: closed ? '▶' : '▼' }));
        } else li.append(el('span', { class: 'tog-space' }));
      }
      const b = el('button', { class: 'doc' + (cur && cur.id === i.id ? ' active' : ''), 'data-id': i.id },
        el('span', { class: 't', text: i.title }),
        el('span', { class: 'd', text: `${i.id} ・ ${label(META.statuses, i.status)} ・ ${shortName(i.assignee)}` + (n ? ` ・ 子 ${n}件` : '') }));
      li.append(b);
      return li;
    }

    function renderList() {
      listEl.replaceChildren();
      const q = filterEl.value.trim();
      const empty = t => listEl.append(el('li', { class: 'empty', text: t }));
      if (q) {
        const items = state.issues.filter(i => inProject(i) && textMatch(i)).sort(sideCmp());
        if (!items.length) return empty('該当するチケットがありません');
        for (const i of items) listEl.append(makeRow(i, 0, true));
        return;
      }
      if (!state.issues.some(inProject)) return empty('チケットはまだありません');
      const walk = (list, depth) => {
        for (const i of list) {
          listEl.append(makeRow(i, depth, false));
          if ((kids.get(i.id) || []).length && !collapsed.has(i.id)) walk(kids.get(i.id), depth + 1);
        }
      };
      walk((kids.get('') || []).filter(inProject), 0);
    }

    // ---------- ボード・一覧 ----------

    function homeItems() { return state.issues.filter(i => inProject(i) && textMatch(i) && fieldMatch(i)); }

    function renderHome() {
      $('vBoard').classList.toggle('on', view === 'board');
      $('vList').classList.toggle('on', view === 'list');
      $('vTimeline').classList.toggle('on', view === 'timeline');
      $('vRecent').classList.toggle('on', view === 'recent');
      $('recentlist').hidden = view !== 'recent';
      $('board').hidden = view !== 'board';
      $('listview').hidden = view !== 'list';
      $('gantt').hidden = view !== 'timeline';
      $('tlctl').hidden = view !== 'timeline';
      $('zoomSel').value = zoom;
      $('newIssue').disabled = !state.projects.length;
      if (!state.projects.length) {
        $('board').hidden = true; $('gantt').hidden = true; $('tlctl').hidden = true; $('listview').hidden = false;
        $('listview').replaceChildren(el('div', { class: 'none-msg', text: 'まず、左上の「＋」でプロジェクトを作成してください。' }));
        return;
      }
      const items = homeItems();
      if (view === 'recent') { $('listview').hidden = true; renderRecentView(items); return; }
      if (view === 'board') renderBoard(items); else if (view === 'timeline') renderTimeline(items); else renderTable(items);
    }

    // ツールバーのメニュー：マウスを乗せると開く／クリックで開いたままにする（タップでも同じ）。外・Escで閉じる
    {
      const wrap = $('vwrap'), btn = $('viewBtn'), panel = $('vpanel');
      let timer = 0, pinned = false;
      const setOpen = open => { clearTimeout(timer); panel.hidden = !open; if (!open) pinned = false; btn.setAttribute('aria-expanded', open ? 'true' : 'false'); };
      btn.addEventListener('click', e => { e.stopPropagation(); if (!panel.hidden && pinned) setOpen(false); else { setOpen(true); pinned = true; } });
      wrap.addEventListener('mouseenter', () => { clearTimeout(timer); if (panel.hidden) setOpen(true); });
      wrap.addEventListener('mouseleave', () => { clearTimeout(timer); timer = setTimeout(() => { if (!pinned && !panel.contains(document.activeElement)) setOpen(false); }, 350); });
      panel.addEventListener('click', e => {
        if (e.target.closest('#vBoard,#vList,#vTimeline,#vRecent')) setOpen(false);   // 表示を選んだら閉じる
        else pinned = true;                                                              // 絞り込みなどは、続けて操作できるよう開いたまま
      });
      document.addEventListener('click', e => { if (!panel.hidden && !wrap.contains(e.target)) setOpen(false); });
      document.addEventListener('keydown', e => { if (e.key === 'Escape' && !panel.hidden) { setOpen(false); btn.focus(); } });
    }

    // 最近の更新：絞り込み（担当・種別・優先度・ステータス）を効かせたまま、更新が新しい順に並べる
    function renderRecentView(items) {
      MetisaUI.recentList($('recentlist'), items.map(i => ({ key: i.id, time: i.updated, title: `${i.id}　${i.title}`,
        sub: shortName(i.assignee), badge: el('span', { class: 'lz ' + i.status, text: label(META.statuses, i.status) }),
        onOpen: () => openIssue(i.id) })),
        { empty: '該当するチケットはありません' });
    }

    function renderBoard(items) {
      const board = $('board');
      board.replaceChildren();
      for (const [sk, sl] of META.statuses) {
        const mine = items.filter(i => i.status === sk).sort(byNumDesc);
        const cards = el('div', { class: 'cards' });
        for (const i of mine) {
          const n = (kids.get(i.id) || []).length;
          const card = el('div', { class: 'card', draggable: 'true', 'data-id': i.id },
            el('span', { class: 'ct', text: i.title }),
            el('div', { class: 'meta' }, typeDot(i.type), el('code', { text: i.id }), prioMark(i.priority),
              n ? el('span', { text: `子${n}` }) : null, dueMark(i), el('span', { class: 'grow' }), avatar(i.assignee)));
          card.addEventListener('click', () => openIssue(i.id));
          card.addEventListener('dragstart', e => { e.dataTransfer.setData('text/plain', i.id); card.classList.add('drag'); });
          card.addEventListener('dragend', () => card.classList.remove('drag'));
          cards.append(card);
        }
        const col = el('section', { class: 'col', 'data-status': sk },
          el('h3', {}, sl, el('span', { class: 'cnt', text: String(mine.length) })), cards);
        col.addEventListener('dragover', e => { e.preventDefault(); col.classList.add('over'); });
        col.addEventListener('dragleave', () => col.classList.remove('over'));
        col.addEventListener('drop', e => { e.preventDefault(); col.classList.remove('over'); moveStatus(e.dataTransfer.getData('text/plain'), sk); });
        board.append(col);
      }
    }

    function renderTable(items) {
      const lv = $('listview');
      if (!items.length) return lv.replaceChildren(el('div', { class: 'none-msg', text: '該当するチケットがありません' }));
      const rows = items.slice().sort((a, b) => b.updated.localeCompare(a.updated)).map(i => {
        const tr = el('tr', {},
          el('td', {}, el('code', { text: i.id })), el('td', {}, typeDot(i.type)), el('td', { text: i.title }),
          el('td', {}, el('span', { class: 'lz ' + i.status, text: label(META.statuses, i.status) })),
          el('td', {}, prioMark(i.priority)), el('td', { text: shortName(i.assignee) }),
          el('td', {}, dateRange(i)), el('td', { text: i.updated }));
        tr.addEventListener('click', () => openIssue(i.id));
        return tr;
      });
      lv.replaceChildren(el('table', {},
        el('thead', {}, el('tr', {}, ...['キー', '', 'タイトル', 'ステータス', '優先', '担当', '期間', '更新'].map(h => el('th', { text: h })))),
        el('tbody', {}, rows)));
    }

    // ---------- タイムライン ----------

    const DAY = 86400000;
    const ZOOMS = { day: 32, week: 14, month: 5, year: 1.5 };   // 1日あたりのpx
    const toIdx = s => { const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(s || ''); return m ? Math.round(Date.UTC(+m[1], +m[2] - 1, +m[3]) / DAY) : null; };
    const fromIdx = n => new Date(n * DAY).toISOString().slice(0, 10);
    const todayIdx = () => { const d = new Date(); return Math.round(Date.UTC(d.getFullYear(), d.getMonth(), d.getDate()) / DAY); };
    const md = s => (s ? s.slice(5).replace('-', '/') : '');
    const isOver = i => i.status !== 'done' && !!(i.due || i.start) && toIdx(i.due || i.start) < todayIdx();
    function dateRange(i) {
      if (!i.start && !i.due) return el('span', { class: 'due', text: '—' });
      return el('span', { class: 'due' + (isOver(i) ? ' over' : ''), text: (i.start ? md(i.start) : '') + (i.start && i.due ? ' → ' : i.start ? ' →' : '→ ') + (i.due ? md(i.due) : '') });
    }
    function dueMark(i) {
      if (!i.due) return null;
      return el('span', { class: 'due' + (isOver(i) ? ' over' : ''), title: '期限', text: '⏰' + md(i.due) });
    }

    let tlCentered = false;

    function tlOrder(items) {
      const set = new Set(items.map(i => i.id));
      const key = i => i.start || i.due || '9999-99-99';
      const cmp = (a, b) => key(a).localeCompare(key(b)) || a.num - b.num;
      const rows = [];
      const walk = (i, depth) => { rows.push({ i, depth }); for (const k of (kids.get(i.id) || []).filter(x => set.has(x.id)).sort(cmp)) walk(k, depth + 1); };
      // 親が絞り込みで除外されている場合は、そのチケットを最上位として扱う
      const tops = items.filter(i => !i.parent || !set.has(i.parent)).sort((a, b) => a.project.localeCompare(b.project) || cmp(a, b));
      for (const t of tops) walk(t, 0);
      return rows;
    }

    function renderTimeline(items) {
      const g = $('gantt');
      if (!items.length) return g.replaceChildren(el('div', { class: 'none-msg', text: '該当するチケットがありません' }));
      const px = ZOOMS[zoom] || ZOOMS.week;
      const today = todayIdx();
      let lo = today, hi = today;
      for (const i of items) for (const d of [toIdx(i.start), toIdx(i.due)]) if (d != null) { lo = Math.min(lo, d); hi = Math.max(hi, d); }
      lo -= 7; hi += 21;
      if (hi - lo < (zoom === 'year' ? 540 : 42)) hi = lo + (zoom === 'year' ? 540 : 42);
      if (zoom === 'year') {   // 年表示は、年の初め〜終わりにそろえる（年の見出しが途中で切れないように）
        lo = Math.round(Date.UTC(new Date(lo * DAY).getUTCFullYear(), 0, 1) / DAY);
        hi = Math.round(Date.UTC(new Date(hi * DAY).getUTCFullYear(), 11, 31) / DAY);
      }
      const days = hi - lo + 1, W = days * px;
      const oldLeft = g.scrollLeft, oldTop = g.scrollTop;

      const scale = el('div', { class: 'gt-scale', style: `width:${W}px` });
      // 見出しは2段：上＝年月（年表示のときは年）、下＝日（年表示のときは月）
      const yearView = zoom === 'year';
      let curMonth = '', lastMo = null;
      for (let n = lo; n <= hi; n++) {
        const d = new Date(n * DAY), x = (n - lo) * px;
        const mk = yearView ? d.toISOString().slice(0, 4) : d.toISOString().slice(0, 7);
        if (mk !== curMonth) {
          curMonth = mk;
          if (lastMo) lastMo.style.width = (x - parseFloat(lastMo.style.left)) + 'px';
          lastMo = el('div', { class: 'mo', style: `left:${x}px` }, el('span', { class: 'mol', text: yearView ? `${d.getUTCFullYear()}年` : `${d.getUTCFullYear()}年${d.getUTCMonth() + 1}月` }));
          scale.append(lastMo);
        }
        if (yearView) {
          if (d.getUTCDate() === 1 || n === lo) {   // 月の区切り（月の長さぶんの幅）
            const days = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth() + 1, 0)).getUTCDate() - d.getUTCDate() + 1;
            const isNowM = d.getUTCFullYear() === new Date().getFullYear() && d.getUTCMonth() === new Date().getMonth();
            scale.append(el('div', { class: 'dy' + (isNowM ? ' td' : ''), style: `left:${x}px;width:${days * px}px`, text: `${d.getUTCMonth() + 1}月` }));
          }
          continue;
        }
        const dow = d.getUTCDay();
        const showNum = px >= 14 || d.getUTCDate() === 1 || (px >= 5 && dow === 1);
        scale.append(el('div', { class: 'dy' + (dow === 0 || dow === 6 ? ' we' : '') + (n === today ? ' td' : ''), style: `left:${x}px;width:${px}px`, text: showNum ? String(d.getUTCDate()) : '' }));
      }
      if (lastMo) lastMo.style.width = (W - parseFloat(lastMo.style.left)) + 'px';
      const wrap = el('div', { class: 'gt', style: `width:calc(var(--lw) + ${W}px)` },
        el('div', { class: 'gt-head' }, el('div', { class: 'gt-corner', text: 'チケット' }), scale));

      for (const { i, depth } of tlOrder(items)) {
        const track = el('div', { class: 'gt-track', style: `width:${W}px;background-size:${px * 7}px 100%` });
        if (px >= 14) for (let n = lo; n <= hi; n++) { const dw = new Date(n * DAY).getUTCDay(); if (dw === 0 || dw === 6) track.append(el('div', { class: 'gt-we', style: `left:${(n - lo) * px}px;width:${px}px` })); }
        track.append(el('div', { class: 'gt-today', style: `left:${(today - lo) * px + px / 2 - 1}px` }));
        const label_ = el('div', { class: 'gt-label', style: `padding-left:${8 + Math.min(depth, 4) * 14}px`, title: `${i.id} ${i.title}` },
          typeDot(i.type), el('code', { text: i.id }), el('span', { class: 'tt', text: i.title }));
        label_.addEventListener('click', () => openIssue(i.id));
        const s = toIdx(i.start), d = toIdx(i.due);
        if (s == null && d == null) {
          const u = el('div', { class: 'gt-undated', text: '＋ 期間を設定' });
          u.addEventListener('click', () => { const a = fromIdx(today); setDates(i.id, a, a); });
          track.append(u);
        } else {
          const a = s != null ? s : d, b = d != null ? d : s;
          const bar = el('div', { class: 'gt-bar ' + i.status + (isOver(i) ? ' over' : ''), 'data-id': i.id,
            title: `${i.id} ${i.title}\n${i.start || '未設定'} → ${i.due || '未設定'}\n（ドラッグで移動／両端で期間変更）` },
            el('span', { class: 'hl' }), el('span', { text: i.title }), el('span', { class: 'hr' }));
          bar.style.left = (a - lo) * px + 'px';
          bar.style.width = Math.max((b - a + 1) * px - 2, 6) + 'px';
          bindBar(bar, i, a, b, px);
          track.append(bar);
        }
        wrap.append(el('div', { class: 'gt-row' }, label_, track));
      }
      g.replaceChildren(wrap);
      if (!tlCentered) { tlCentered = true; g.scrollLeft = Math.max(0, (today - lo) * px - 120); }
      else { g.scrollLeft = oldLeft; g.scrollTop = oldTop; }
      g._lo = lo;
    }

    // バーのドラッグ（移動・左右端でのリサイズ）。動かさずに離したらチケットを開く
    function bindBar(bar, i, a, b, px) {
      bar.addEventListener('pointerdown', e => {
        if (e.button != null && e.button !== 0) return;
        const mode = e.target.classList.contains('hl') ? 'l' : e.target.classList.contains('hr') ? 'r' : 'm';
        const x0 = e.clientX, left0 = parseFloat(bar.style.left), w0 = parseFloat(bar.style.width);
        let delta = 0, moved = false;
        bar.setPointerCapture(e.pointerId);
        const move = ev => {
          const dx = ev.clientX - x0;
          if (!moved && Math.abs(dx) < 4) return;
          moved = true; bar.classList.add('dragging');
          delta = Math.round(dx / px);
          if (mode === 'm') bar.style.left = left0 + delta * px + 'px';
          else if (mode === 'l') { delta = Math.min(delta, b - a); bar.style.left = left0 + delta * px + 'px'; bar.style.width = w0 - delta * px + 'px'; }
          else { delta = Math.max(delta, a - b); bar.style.width = w0 + delta * px + 'px'; }
        };
        const up = ev => {
          bar.removeEventListener('pointermove', move); bar.removeEventListener('pointerup', up); bar.removeEventListener('pointercancel', up);
          bar.classList.remove('dragging');
          if (!moved) return openIssue(i.id);
          if (ev.type === 'pointercancel' || delta === 0) return renderHome();
          // 移動：設定済みの日付だけをずらす／リサイズ：開始日・期限の両方を確定する
          if (mode === 'm') setDates(i.id, i.start ? fromIdx(toIdx(i.start) + delta) : '', i.due ? fromIdx(toIdx(i.due) + delta) : '');
          else setDates(i.id, fromIdx(mode === 'l' ? a + delta : a), fromIdx(mode === 'r' ? b + delta : b));
        };
        bar.addEventListener('pointermove', move); bar.addEventListener('pointerup', up); bar.addEventListener('pointercancel', up);
      });
    }

    async function setDates(id, start, due) {
      try {
        await api('save', { id, start, due }, true);
        await refresh();
        msg('期間を更新しました');
      } catch (e) {
        msg('期間を更新できませんでした：' + e.message, true);
        renderHome();
      }
    }

    function scrollToToday() {
      const g = $('gantt'), px = ZOOMS[zoom] || ZOOMS.week;
      if (g._lo != null) g.scrollLeft = Math.max(0, (todayIdx() - g._lo) * px - 120);
    }

    async function moveStatus(id, st) {
      const i = byId.get(id);
      if (!i || i.status === st) return;
      const old = i.status;
      i.status = st;
      renderHome(); renderList();
      try {
        await api('save', { id, status: st }, true);
        msg(`${id} を「${label(META.statuses, st)}」にしました`);
        await refresh();
      } catch (e) {
        i.status = old; renderHome(); renderList();
        msg('ステータスの変更に失敗しました：' + e.message, true);
      }
    }

    // ---------- URL ----------

    function idFromLocation() {
      const q = new URLSearchParams(location.search).get('id');
      if (q && ID_RE.test(q)) return q;   // チケットIDだけ（WEB のようなキーのみはプロジェクト扱い）
      const m = location.pathname.match(/\/([A-Z][A-Z0-9]{1,9}-[0-9]+)$/);
      return m ? m[1] : '';
    }
    function projectFromLocation() {
      const sp = new URLSearchParams(location.search);
      const q = (sp.get('p') || sp.get('id') || '').toUpperCase();
      if (KEY_RE.test(q)) return q;
      const m = location.pathname.match(/\/([A-Z][A-Z0-9]{1,9})\/?$/);
      return m ? m[1] : '';
    }
    // アドレスバーのURL: チケット /ticket/WEB-1、プロジェクト /ticket/WEB、全プロジェクト /ticket/
    // （permalink_base が無いときは index.cgi?id=WEB-1 / index.cgi?p=WEB の形）
    function urlFor(id) {
      const key = id || project;
      if (PERMA_BASE) return new URL(key ? PERMA_BASE + key : PERMA_BASE, location.origin).pathname;
      return key ? ep + (id ? '?id=' : '?p=') + encodeURIComponent(key) : ep;
    }
    function syncUrl(id, how = 'push') {
      if (how === 'none') return;
      window.MetisaUI.navigate(urlFor(id), how);
    }
    function homeTitle() {
      const pj = state.projects.find(p => p.key === project);
      return pj ? `${pj.key} ${pj.name} - Ticket` : 'Ticket';
    }
    // プロジェクトを切り替える（URLも /ticket/WEB になる）
    function selectProject(key, how = 'push') {
      project = key; store('ticket_project', project);
      renderProjects(); renderList(); renderHome();
      if (!cur) { document.title = homeTitle(); syncUrl('', how); }
    }

    // ---------- 詳細 ----------

    const confirmDiscard = () => MetisaUI.discardOk(dirty, '破棄しますか？');

    function setMode(m) {
      mode = m;
      document.body.classList.toggle('mode-edit', m === 'edit');
      document.body.classList.toggle('mode-view', m !== 'edit');
      $('modebadge').textContent = m === 'edit' ? '編集中' : '';
      $('modebadge').hidden = m !== 'edit';
      togglePageMenu(false);
    }

    function showHome(urlHow = 'push') {
      cur = null; dirty = false;
      document.title = homeTitle();
      $('detail').hidden = true; $('home').hidden = false;
      setMode('view');
      syncUrl('', urlHow);
      renderList();
    }

    // 本文中のURLと、既存チケットのID（KEY-12）をリンクにする
    function linkify(target, text) {
      target.replaceChildren();
      const re = /(https?:\/\/[^\s<>"']+)|\b([A-Z][A-Z0-9]{1,9}-[0-9]+)\b/g;
      let last = 0, m;
      while ((m = re.exec(text))) {
        if (m.index > last) target.append(text.slice(last, m.index));
        if (m[1]) target.append(el('a', { href: m[1], target: '_blank', rel: 'noopener noreferrer', text: m[1] }));
        else if (byId.has(m[2])) {
          const id = m[2];
          target.append(el('a', { class: 'xref', title: byId.get(id).title, text: id, onclick: () => tryOpen(id) }));
        } else target.append(m[2]);
        last = m.index + m[0].length;
      }
      if (last < text.length) target.append(text.slice(last));
    }

    async function tryOpen(id) { if (confirmDiscard()) openIssue(id, { force: true }); }

    function fillSelect(sel, items, value) {
      sel.replaceChildren(...items.map(([v, t]) => el('option', { value: v, text: t })));
      sel.value = value;
    }

    function renderDetail(keepEdit = false) {
      const c = cur, isNew = !c.id;
      $('home').hidden = true; $('detail').hidden = false;
      document.title = isNew ? '新規チケット - Ticket' : `${c.id} ${c.title} - Ticket`;
      $('dId').textContent = isNew ? `新規チケット（${c.project}）` : c.id;
      $('pmId').textContent = isNew ? '未保存' : 'ID ' + c.id;
      $('vTitle').textContent = c.title || '（タイトル未設定）';
      if (c.description) linkify($('vDesc'), c.description); else $('vDesc').replaceChildren(el('span', { class: 'placeholder', text: '説明はありません' }));
      if (!keepEdit) { $('eTitle').value = c.title; $('eDesc').value = c.description || ''; }

      fillSelect($('fStatusSel'), META.statuses.map(s => [s[0], s[1]]), c.status);
      fillSelect($('fTypeSel'), META.types.map(s => [s[0], s[1]]), c.type);
      fillSelect($('fPrioSel'), META.priorities.map(s => [s[0], s[1]]), c.priority);
      fillSelect($('fAssSel'), [['', '未割当'], ...state.users.map(u => [u, shortName(u)])], c.assignee || '');
      $('fLabels').value = (c.labels || []).join(', ');
      $('fStart').value = c.start || ''; $('fDue').value = c.due || '';
      const banned = c.id ? descendantIds(c.id) : new Set();
      if (c.id) banned.add(c.id);
      fillSelect($('fParentSel'), [['', '（なし）'], ...state.issues
        .filter(i => i.project === c.project && !banned.has(i.id)).sort(byNumDesc)
        .map(i => [i.id, `${i.id}　${i.title}`.slice(0, 60)])], c.parent || '');

      $('info').textContent = isNew ? '保存すると、チケット番号が付きます。' :
        `報告者：${shortName(c.reporter)}\n作成：${c.created}\n更新：${c.updated}`;
      $('info').style.whiteSpace = 'pre-line';

      // 親の階層
      const crumbs = $('crumbs');
      crumbs.replaceChildren();
      const pj = state.projects.find(p => p.key === c.project);
      crumbs.append(el('button', { text: pj ? `${pj.key} ${pj.name}` : c.project, onclick: () => { if (confirmDiscard()) { project = c.project; store('ticket_project', project); renderProjects(); showHome(); renderHome(); } } }));
      const chain = [];
      let p = c.parent;
      while (p && byId.has(p) && chain.length < 50) { chain.unshift(byId.get(p)); p = byId.get(p).parent; }
      for (const a of chain) { crumbs.append('›', el('button', { text: a.title, onclick: () => tryOpen(a.id) })); }
      if (!isNew) crumbs.append('›', el('span', { class: 'cur', text: c.id }));
      crumbs.hidden = false;

      // 子チケット
      const ks = isNew ? [] : (kids.get(c.id) || []);
      $('kidsBox').hidden = !ks.length;
      $('kidList').replaceChildren(...ks.map(k => el('li', {}, el('button', { onclick: () => tryOpen(k.id), text: `${k.id}　${k.title}（${label(META.statuses, k.status)}）` }))));

      // コメント
      $('cmBox').hidden = isNew;
      const cms = c.comments || [];
      $('comments').replaceChildren(...cms.map(m => {
        const body = el('div', { class: 'cmb' });
        linkify(body, m.body);
        return el('div', { class: 'cm' }, el('div', { class: 'cmh' }, el('b', { text: shortName(m.by) }), '　' + m.at), body);
      }));

      $('childBtn').disabled = isNew; $('histBtn').disabled = isNew; $('blBtn').disabled = isNew; $('copyLink').disabled = isNew; $('delBtn').disabled = isNew;
      renderList();
    }

    async function openIssue(id, opts = {}) {
      if (!opts.force && !confirmDiscard()) return false;
      try {
        const j = await api('load', { id });
        cur = j.issue; dirty = false;
        // 別のプロジェクトのチケットを開いたときは、サイドバーもそのプロジェクトに合わせる
        if (project && cur.project !== project) { project = cur.project; store('ticket_project', project); renderProjects(); }
        setMode('view');
        renderDetail();
        syncUrl(id, opts.url || 'push');
        window.scrollTo(0, 0); $('main').scrollTop = 0;
        if (window.innerWidth <= 720) document.body.classList.add('side-closed');
        return true;
      } catch (e) {
        msg('チケットを開けませんでした：' + e.message, true);
        return false;
      }
    }

    function startNew(parent = '') {
      if (!confirmDiscard()) return;
      const pj = project || (cur && cur.project) || (state.projects[0] || {}).key;
      if (!pj) return msg('先にプロジェクトを作成してください', true);
      const par = parent && byId.get(parent);
      cur = { id: '', project: par ? par.project : pj, title: '', description: '', type: 'task', status: 'todo',
              priority: 'medium', assignee: ME, parent: par ? par.id : '', labels: [], start: '', due: '', comments: [] };
      dirty = false;
      setMode('edit');
      renderDetail();
      syncUrl('');
      $('eTitle').focus();
    }

    async function saveIssue(toView) {
      if (!cur || saving) return;
      const title = $('eTitle').value.trim();
      if (!title) return msg('タイトルを入力してください', true);
      const params = { id: cur.id, title, desc64: toBase64($('eDesc').value) };
      if (!cur.id) Object.assign(params, { project: cur.project, type: cur.type, status: cur.status, priority: cur.priority,
                                          assignee: cur.assignee || '', labels: (cur.labels || []).join(','), parent: cur.parent || '', start: cur.start || '', due: cur.due || '' });
      saving = true; msg('保存中…');
      try {
        const j = await api('save', params, true);
        cur = j.issue; dirty = false;
        if (toView || j.created) setMode('view');
        await refresh();
        renderDetail(mode === 'edit');
        syncUrl(cur.id, 'replace');
        msg(j.created ? `${cur.id} を作成しました` : '保存しました');
      } catch (e) {
        msg('保存に失敗しました：' + e.message, true);
      } finally { saving = false; }
    }

    // 右側の項目は、保存済みのチケットでは変更と同時に反映する（新規の下書きは、最初の保存でまとめて送る）
    async function fieldChanged(name, value) {
      if (!cur) return;
      if (!cur.id) {
        cur[name] = name === 'labels' ? value.split(/[,、\s]+/).filter(Boolean) : value;
        dirty = true;
        return;
      }
      try {
        const j = await api('save', { id: cur.id, [name]: value }, true);
        cur = j.issue;
        await refresh();
        renderDetail(mode === 'edit');
        msg('更新しました');
      } catch (e) {
        msg('更新に失敗しました：' + e.message, true);
        renderDetail(mode === 'edit');
      }
    }

    async function sendComment() {
      const body = $('cBody').value.trim();
      if (!cur || !cur.id || !body) return;
      try {
        const j = await api('comment', { id: cur.id, body64: toBase64(body) }, true);
        cur = j.issue; $('cBody').value = '';
        await refresh();
        renderDetail(mode === 'edit');
        msg('コメントしました');
      } catch (e) { msg('コメントに失敗しました：' + e.message, true); }
    }

    async function deleteIssue() {
      if (!cur || !cur.id) return;
      const n = (kids.get(cur.id) || []).length;
      if (!confirm(`「${cur.title}」を削除しますか？` + (n ? `\n子チケット${n}件は、ひとつ上の階層に繰り上がります。` : '') + '\n（ファイルはゴミ箱フォルダに移されます）')) return;
      try {
        await api('delete', { id: cur.id }, true);
        msg(`${cur.id} を削除しました`);
        showHome();
        await refresh();
      } catch (e) { msg('削除に失敗しました：' + e.message, true); }
    }

    function changeText(c) {
      const names = { title: 'タイトル', description: '説明', type: '種別', status: 'ステータス', priority: '優先度', assignee: '担当者', labels: 'ラベル', parent: '親チケット', start: '開始日', due: '期限' };
      const f = names[c.f] || c.f;
      if (c.f === 'description') return f + 'を更新';
      const v = x => {
        if (c.f === 'status') return label(META.statuses, x);
        if (c.f === 'type') return label(META.types, x);
        if (c.f === 'priority') return label(META.priorities, x);
        if (c.f === 'labels') return (x || []).length ? x.join(', ') : 'なし';
        return x || (c.f === 'assignee' ? '未割当' : c.f === 'start' || c.f === 'due' ? '未設定' : 'なし');
      };
      return `${f}：${v(c.from)} → ${v(c.to)}`;
    }

    async function showHistory() {
      if (!cur || !cur.id) return;
      try {
        const j = await api('history', { id: cur.id });
        $('histTitle').textContent = `${cur.id} の更新履歴`;
        $('histlist').replaceChildren(...(j.history.length ? j.history.map(h =>
          el('div', { class: 'he' }, el('div', { class: 'w', text: `${h.at}　${shortName(h.by)}` }),
            el('div', { class: 'c', text: h.note || h.changes.map(changeText).join(' ／ ') }))) : [el('div', { class: 'empty', text: '履歴はありません' })]));
        $('histdlg').hidden = false;
      } catch (e) { msg('履歴を取得できませんでした：' + e.message, true); }
    }

    async function copyLink() {
      if (!cur || !cur.id) return;
      const url = PERMA_BASE ? PERMA_BASE + cur.id : location.origin + ep + '?id=' + encodeURIComponent(cur.id);
      try { await navigator.clipboard.writeText(url); msg('リンクをコピーしました'); }
      catch (_) { window.prompt('このリンクをコピーしてください', url); }
    }

    // ---------- プロジェクトの作成・編集 ----------

    function openProjDlg(m) {
      projMode = m;
      const p = state.projects.find(x => x.key === project);
      $('projTitle').textContent = m === 'new' ? 'プロジェクトを作成' : 'プロジェクトを編集';
      $('pKey').value = m === 'new' ? '' : p.key; $('pKey').disabled = m !== 'new';
      $('pName').value = m === 'new' ? '' : p.name; $('pDesc').value = m === 'new' ? '' : p.desc;
      $('projdlg').hidden = false;
      (m === 'new' ? $('pKey') : $('pName')).focus();
    }

    async function saveProject() {
      const key = $('pKey').value.trim().toUpperCase();
      try {
        await api('project_save', { key, name: $('pName').value, desc: $('pDesc').value, create: projMode === 'new' ? '1' : '0' }, true);
        $('projdlg').hidden = true;
        await refresh();
        if (projMode === 'new') selectProject(key);   // 作ったプロジェクトに切り替え、URLも /ticket/KEY にする
        msg('プロジェクトを保存しました');
      } catch (e) { msg(e.message, true); }
    }


    // ---------- イベント ----------

    $('menu').addEventListener('click', () => document.body.classList.toggle('side-closed'));
    filterEl.addEventListener('input', () => { renderList(); renderHome(); });
    $('projSel').addEventListener('change', e => selectProject(e.target.value));
    $('projNew').addEventListener('click', () => openProjDlg('new'));
    $('projEdit').addEventListener('click', () => project && openProjDlg('edit'));
    $('pCancel').addEventListener('click', () => { $('projdlg').hidden = true; });
    $('pSave').addEventListener('click', saveProject);
    $('vBoard').addEventListener('click', () => { view = 'board'; store('ticket_view', view); renderHome(); });
    $('vList').addEventListener('click', () => { view = 'list'; store('ticket_view', view); renderHome(); });
    $('vTimeline').addEventListener('click', () => { view = 'timeline'; tlCentered = false; store('ticket_view', view); renderHome(); });
    $('vRecent').addEventListener('click', () => { view = 'recent'; store('ticket_view', view); renderHome(); });
    $('zoomSel').addEventListener('change', () => { zoom = $('zoomSel').value; store('ticket_zoom', zoom); tlCentered = false; renderHome(); });
    $('tlToday').addEventListener('click', scrollToToday);
    for (const id of ['fAssignee', 'fType', 'fPrio', 'fStatus']) $(id).addEventListener('change', renderHome);
    $('newIssue').addEventListener('click', () => startNew(''));
    $('backBtn').addEventListener('click', () => { if (confirmDiscard()) showHome(); });
    // チケットのメニュー（タイトルの横に浮かせたボタン）
    const pageMenu = $('pageMenu'), pageMenuBtn = $('pageMenuBtn');
    function togglePageMenu(open) {
      $('pageMenu').hidden = !open;
      $('pageMenuBtn').setAttribute('aria-expanded', open ? 'true' : 'false');
    }
    pageMenuBtn.addEventListener('click', e => { e.stopPropagation(); togglePageMenu(pageMenu.hidden); });
    pageMenu.addEventListener('click', e => { if (e.target.closest('button')) togglePageMenu(false); });
    document.addEventListener('click', e => { if (!pageMenu.hidden && !$('pagetools').contains(e.target)) togglePageMenu(false); });
    document.addEventListener('keydown', e => { if (e.key === 'Escape' && !pageMenu.hidden) { togglePageMenu(false); pageMenuBtn.focus(); } });
    $('editBtn').addEventListener('click', () => { setMode('edit'); $('eTitle').focus(); });
    $('saveBtn').addEventListener('click', () => saveIssue(false));
    $('saveView').addEventListener('click', () => saveIssue(true));
    $('cancelEdit').addEventListener('click', () => {
      if (!confirmDiscard()) return;
      dirty = false;
      if (!cur.id) return showHome();
      setMode('view'); renderDetail();
    });
    $('childBtn').addEventListener('click', () => cur && cur.id && startNew(cur.id));
    $('histBtn').addEventListener('click', showHistory);
    $('blBtn').addEventListener('click', () => { if (cur && cur.id) MetisaUI.backlinks({ url: ep + '?action=backlinks&id=' + encodeURIComponent(cur.id), title: '被リンク：' + cur.id }); });
    $('histClose').addEventListener('click', () => { $('histdlg').hidden = true; });
    $('copyLink').addEventListener('click', copyLink);
    $('delBtn').addEventListener('click', deleteIssue);
    $('cSend').addEventListener('click', sendComment);
    $('eTitle').addEventListener('input', () => { dirty = true; });
    $('eDesc').addEventListener('input', () => { dirty = true; });
    $('fStatusSel').addEventListener('change', e => fieldChanged('status', e.target.value));
    $('fTypeSel').addEventListener('change', e => fieldChanged('type', e.target.value));
    $('fPrioSel').addEventListener('change', e => fieldChanged('priority', e.target.value));
    $('fAssSel').addEventListener('change', e => fieldChanged('assignee', e.target.value));
    $('fParentSel').addEventListener('change', e => fieldChanged('parent', e.target.value));
    $('fLabels').addEventListener('change', e => fieldChanged('labels', e.target.value));
    $('fStart').addEventListener('change', e => fieldChanged('start', e.target.value));
    $('fDue').addEventListener('change', e => fieldChanged('due', e.target.value));

    // サイドバー：トグルと項目のクリック
    listEl.addEventListener('click', e => {
      const t = e.target.closest('[data-toggle]');
      if (t) {
        const id = t.dataset.toggle;
        if (collapsed.has(id)) collapsed.delete(id); else collapsed.add(id);
        store(COLLAPSE_KEY, JSON.stringify([...collapsed]));
        return renderList();
      }
      const b = e.target.closest('button.doc');
      if (b) openIssue(b.dataset.id);
    });

    document.addEventListener('keydown', e => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 's' && cur && mode === 'edit') { e.preventDefault(); saveIssue(false); }
      if (e.key === 'Escape') { $('projdlg').hidden = true; $('histdlg').hidden = true; }
    });
    MetisaUI.guardUnload(() => dirty);   // 共通（lib/ui.rb）

    // ブラウザの「戻る／進む」：URLのIDに合わせて開く
    window.addEventListener('popstate', async () => {
      const id = idFromLocation();
      let ok = true;
      if (id) ok = await openIssue(id, { url: 'none' });
      else if (cur && !confirmDiscard()) ok = false;
      else {
        const pk = projectFromLocation();
        project = state.projects.some(p => p.key === pk) ? pk : '';   // URLのプロジェクトに合わせる
        store('ticket_project', project);
        renderProjects();
        showHome('none');
        renderList(); renderHome();
      }
      if (!ok) syncUrl(cur ? cur.id : '', 'push');   // 移動しなかったときは、アドレスバーを元に戻す
    });

    // 画面が狭い端末ではサイドバーを閉じた状態で始める
    if (window.innerWidth <= 720) document.body.classList.add('side-closed');
    setMode('view');
    refresh()
      .then(async () => {
        const id = INITIAL_ID || idFromLocation();
        if (id) {
          if (!(await openIssue(id, { url: 'replace', force: true }))) syncUrl('', 'replace');
          return;
        }
        const pk = INITIAL_PROJECT || projectFromLocation();
        if (pk) {
          if (state.projects.some(p => p.key === pk)) selectProject(pk, 'replace');
          else { msg(`プロジェクト ${pk} が見つかりません`, true); selectProject('', 'replace'); }
        } else if (project) syncUrl('', 'replace');   // 前回のプロジェクトを開き直したときも、URLを合わせる
      })
      .catch(e => msg('一覧の取得に失敗しました：' + e.message, true));
  })();
  </script>
  </body>
  </html>
  HTML

  # ---------- ルーティング ----------

  # Rubyの CGI は POST のとき QUERY_STRING を読まないため、
  # POST（保存）でも URL の ?action=... を拾えるようにする。
  def requested_action(cgi)
    act = cgi['action'].to_s
    act = Array(CGI.parse(ENV['QUERY_STRING'].to_s)['action']).first.to_s if act.empty?
    act
  end

  def dispatch(cgi)
    if (problem = config_problem)
      return send_html(cgi, html_message('設定が不完全です', problem), '500 Internal Server Error')
    end

    action = requested_action(cgi)
    case action
          when 'list', 'load', 'save', 'comment', 'delete', 'history', 'backlinks', 'project_save'
      email = current_email(cgi)
      return send_json(cgi, { ok: false, error: 'login required' }, '401 Unauthorized') unless email

      case action
      when 'list'         then handle_list(cgi, email)
      when 'load'         then handle_load(cgi)
      when 'comment'      then handle_comment(cgi, email)
      when 'delete'       then handle_delete(cgi)
      when 'history'      then handle_history(cgi)
      when 'backlinks'    then handle_backlinks(cgi)
      when 'project_save' then handle_project_save(cgi, email)
      else                     handle_save(cgi, email)
      end
    else
      email = current_email(cgi)
      rid   = requested_id(cgi)
      rp    = requested_project(cgi)
      # id=WEB のようにプロジェクトキーだけが来たときは、プロジェクトとして扱う
      if rp.empty? && rid.match?(KEY_RE)
        rp  = rid
        rid = ''
      end
      if email
        meta = { statuses: STATUSES, types: TYPES, priorities: PRIORITIES }
        page = PAGE.sub('{{SCRIPT_JS}}') { js_literal(script_path) }
                   .sub('{{PERMA_JS}}') { js_literal(permalink_base) }
                   .sub('{{ID_JS}}') { js_literal(rid) }
                   .sub('{{PROJECT_JS}}') { js_literal(rp) }
                   .sub('{{EMAIL_JS}}') { js_literal(email) }
                   .sub('{{META_JS}}') { js_json(meta) }
                   .sub('{{SCRIPT_HTML}}') { CGI.escapeHTML(script_path) }
                   .sub('{{EMAIL}}') { CGI.escapeHTML(email) }
        send_html(cgi, page)
      else
        target = rid.empty? ? rp : rid   # ログイン後に戻る先（チケットID or プロジェクトキー）
        login_url = script_path + '?action=login' + (target.empty? ? '' : "&id=#{target}")
        send_html(cgi, LOGIN_PAGE.sub('{{LOGIN_URL}}') { CGI.escapeHTML(login_url) })
      end
    end
  end

end
