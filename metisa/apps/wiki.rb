require 'cgi'
require 'json'
require 'net/http'
require 'openssl'
require 'securerandom'
require 'uri'
require 'date'
require 'digest'

# frozen_string_literal: true
module WikiApp
  extend self
  BASE_DIR       = File.expand_path('..', File.dirname(__FILE__))
  DATA_DIR       = File.join(BASE_DIR, 'data', 'wiki')
  CONFIG_PATH    = File.join(BASE_DIR, 'config', 'config.json')
  NAME_RE        = /\A[A-Za-z0-9_\-]{1,50}\z/
  MAX_BYTES      = 1_000_000
  ALLOWED_TAGS   = %w[p br b strong i em u s h1 h2 h3 ul ol li blockquote a span div hr pre code
                      table thead tbody tr th td img].freeze
  # 画像：data/images/<24桁のランダム16進>.<拡張子>。本文には data-img="<ファイル名>" だけを残す
  MAX_IMAGE_BYTES = 8_000_000
  IMAGE_NAME_RE   = /\A[a-f0-9]{24}\.(?:png|jpg|gif|webp)\z/
  IMAGE_TYPES     = { 'png' => 'image/png', 'jpg' => 'image/jpeg', 'gif' => 'image/gif', 'webp' => 'image/webp' }.freeze
  # ブラウザが打ち消し線に使う別名タグは <s> にそろえる
  TAG_ALIASES    = { 'strike' => 's', 'del' => 's' }.freeze

  # ---------- 設定 ----------

  def config
    @config ||= JSON.parse(File.read(CONFIG_PATH, encoding: 'utf-8'))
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

  # 共有アイコンの置き場所（config.json の icon_base。既定は /shared/icons/）。
  # wiki・チケット管理・ホワイトボード・DB で同じ画像を使えるよう、ドメイン直下の共有ディレクトリに置く
  def icon_base
    b = config['icon_base'].to_s.strip
    b = '/shared/icons/' if b.empty?
    b.end_with?('/') ? b : "#{b}/"
  end

  # 絶対パスなので、/wiki/<ID> のようなURLからでも読める
  def icon_links
    d = CGI.escapeHTML(icon_base)
    [%(<link rel="icon" href="#{d}favicon.ico" sizes="any">),
     %(<link rel="icon" type="image/png" sizes="48x48" href="#{d}favicon-48.png">),
     %(<link rel="icon" type="image/png" sizes="96x96" href="#{d}favicon-96.png">),
     %(<link rel="icon" type="image/png" sizes="192x192" href="#{d}favicon-192.png">),
     %(<link rel="apple-touch-icon" href="#{d}apple-touch-icon.png">),
     %(<link rel="manifest" href="#{CGI.escapeHTML(script_path)}?action=manifest">),
     %(<meta name="theme-color" content="#2f3640">)].join("\n")
  end

  # ホーム画面に追加するためのマニフェスト（ログイン不要。アプリごとの名前・開始URLを返す）
  def handle_manifest(cgi)
    d = icon_base
    dir = script_dir.sub(%r{/+\z}, '') + '/'
    m = { name: 'wiki', short_name: 'wiki', description: 'wiki（WYSIWYG エディタ）',
          start_url: dir, scope: dir, display: 'standalone', background_color: '#ffffff', theme_color: '#2f3640', lang: 'ja',
          icons: [{ src: "#{d}favicon-192.png", sizes: '192x192', type: 'image/png', purpose: 'any' },
                  { src: "#{d}icon-512.png", sizes: '512x512', type: 'image/png', purpose: 'any' },
                  { src: "#{d}icon-512.png", sizes: '512x512', type: 'image/png', purpose: 'maskable' }] }
    cgi.out('type' => 'application/manifest+json; charset=utf-8', 'Cache-Control' => 'public, max-age=3600') { JSON.generate(m) }
  end

  def script_path
    ENV.fetch('SCRIPT_NAME', '/')
  end

  # パーマリンクの土台URL（config.json の permalink_base。例: https://kawanoyuki.com/wiki/）
  # 未設定なら nil で、その場合は index.cgi?id=<ID> 形式になる
  def permalink_base
    b = config['wiki_permalink_base'].to_s.strip
    return nil unless b.match?(%r{\A(https?://|/)}i)
    b.end_with?('/') ? b : b + '/'
  end

  def doc_url(id)
    base = permalink_base
    base ? base + id : "#{script_path}?id=#{id}"
  end

  # <script> の中へ安全に埋め込める JSON 文字列にする
  def js_literal(value)
    Metisa::Http.js_literal(value)
  end

  # チケット管理アプリの場所（config.json の ticket_base。既定は /ticket/）
  def ticket_base
    b = config['ticket_base'].to_s.strip
    b = '/ticket/' if b.empty?
    b.end_with?('/') ? b : "#{b}/"
  end

  # ホワイトボード（board）アプリの場所（config.json の board_base。既定は /board/）。ボードの埋め込みで使う
  def board_base
    b = config['board_base'].to_s.strip
    b = '/board/' if b.empty?
    b.end_with?('/') ? b : "#{b}/"
  end

  # db（データベース）アプリの場所（config.json の db_base。既定は /db/）。DB表の埋め込みで使う
  def db_base
    b = config['db_base'].to_s.strip
    b = '/db/' if b.empty?
    b.end_with?('/') ? b : "#{b}/"
  end

  # 地図ライブラリ Leaflet の置き場所（config.json の leaflet_base。既定は /shared/leaflet/）
  def leaflet_base
    b = config['leaflet_base'].to_s.strip
    b = '/shared/leaflet/' if b.empty?
    b.end_with?('/') ? b : "#{b}/"
  end

  def requested_id(cgi)
    id = cgi['id'].to_s
    (valid_name?(id) && !reserved_id?(id)) ? id : ''   # top は専用画面（IDなしと同じ）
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

  # ---------- ドキュメント API ----------

  def valid_name?(name)
    Metisa::Input.valid_name?(name)
  end

  def doc_path(id)
    File.join(DATA_DIR, "#{id}.html")
  end

  # 文書タイトルは本文とは別ファイル（<id>.title）に保存する
  def title_path(id)
    File.join(DATA_DIR, "#{id}.title")
  end

  # ファイル名（ID）は自動採番：日時 + ランダム文字列
  def new_doc_id
    Metisa::Input.new_id { |id| File.exist?(doc_path(id)) }
  end

  def clean_title(raw)
    Metisa::Input.label(raw, 100, '無題')
  end

  # タイトル未設定の旧データは、ファイル名をそのままタイトルとして扱う
  def read_title(id)
    path = title_path(id)
    File.file?(path) ? clean_title(File.read(path, encoding: 'utf-8')) : id
  end

  # 許可タグ以外は除去し、属性はすべて捨てる。
  # 例外として a[href] は http(s)/mailto/相対/# のみ残す（javascript: 等は不可）。
  # ※プロトタイプ用の簡易サニタイザ。公開運用時は専用ライブラリの導入を推奨。
  # 許可したタグ・属性だけを残す。走査は共通の Metisa::Sanitize、タグごとの判断はここ（wiki のウィジェットの決まり）
  def sanitize(html)
    Metisa::Sanitize.transform(html) { |closing, tag, attrs| sanitize_tag(closing, TAG_ALIASES.fetch(tag, tag), attrs) }
  end

  def sanitize_tag(closing, tag, attrs)
    return '' unless ALLOWED_TAGS.include?(tag)
    if tag == 'img'   # 自分のサーバーにアップロードした画像だけ。外部URL・data: などは捨てる
      nm = closing.empty? ? attrs[/\bdata-img\s*=\s*"([^"]*)"/i, 1] : nil
      return '' unless nm && nm.match?(IMAGE_NAME_RE)
      w  = attrs[/\bdata-w\s*=\s*"([0-9]{2,4})"/i, 1]    # 表示幅（px）。無ければ元の大きさ
      al = attrs[/\bdata-al\s*=\s*"(left|center|right)"/i, 1]   # 配置
      w  = nil unless w && w.to_i.between?(16, 4000)
      return %(<img data-img="#{nm}"#{w ? %( data-w="#{w.to_i}") : ''}#{al ? %( data-al="#{al}") : ''}>)
    end
    return "</#{tag}>" unless closing.empty?
    if tag == 'a'
      href = attrs[/\bhref\s*=\s*"([^"]*)"/i, 1] || attrs[/\bhref\s*=\s*'([^']*)'/i, 1]
      if href && href.strip.match?(%r{\A(https?://|mailto:|/|#)}i)
        # チケットへのリンク：チケットID（と、色分け用のステータス）だけ残す
        tk = attrs[/\bdata-ticket\s*=\s*"([A-Z][A-Z0-9]{1,9}-[0-9]{1,9})"/, 1]
        if tk
          st = attrs[/\bdata-st\s*=\s*"(todo|doing|review|done)"/, 1]
          return %(<a href="#{CGI.escapeHTML(CGI.unescapeHTML(href.strip))}" class="papyru-ticket" data-ticket="#{tk}"#{st ? %( data-st="#{st}") : ''} rel="noopener noreferrer">)
        end
        return %(<a href="#{CGI.escapeHTML(CGI.unescapeHTML(href.strip))}" rel="noopener noreferrer">)
      end
      return '<a>'
    end
    # 埋め込み部品（子ページ一覧・目次）。中身はブラウザが表示のたびに作るので、空の div だけを残す
    if tag == 'div'
      wk = attrs[/\bclass\s*=\s*"\s*(papyru-(?:children(?:-all)?|toc(?:-[12])?))\s*"/i, 1]
      return %(<div class="#{wk.downcase}">) if wk
      if attrs.match?(/\bclass\s*=\s*"\s*papyru-db\s*"/i)   # DB表：クエリの名前だけ data-dbq に残す
        sq = attrs[/\bdata-dbq\s*=\s*"([^"]*)"/i, 1].to_s
        sq = '' unless valid_name?(sq)
        return %(<div class="papyru-db" data-dbq="#{sq}">)
      end
      if attrs.match?(/\bclass\s*=\s*"\s*papyru-tkproj\s*"/i)   # チケットのプロジェクト：キーと表示（一覧・ボード・タイムライン）だけ残す
        tp = attrs[/\bdata-tp\s*=\s*"([^"]*)"/i, 1].to_s
        tp = '' unless tp.match?(/\A[A-Z][A-Z0-9]{1,9}\z/)
        tv = attrs[/\bdata-tv\s*=\s*"([^"]*)"/i, 1].to_s
        tv = 'list' unless %w[list board timeline].include?(tv)
        return %(<div class="papyru-tkproj" data-tp="#{tp}" data-tv="#{tv}">)
      end
      if attrs.match?(/\bclass\s*=\s*"\s*papyru-board\s*"/i)   # ホワイトボード：ボードIDだけ data-bid に残す
        bid = attrs[/\bdata-bid\s*=\s*"([^"]*)"/i, 1].to_s
        bid = '' unless valid_name?(bid)
        bz = attrs[/\bdata-bz\s*=\s*"([0-9]{2,3})"/i, 1].to_i
        bz = 0 unless bz.between?(10, 400)   # 表示倍率（%）。0＝ページの幅に合わせる
        return %(<div class="papyru-board" data-bid="#{bid}"#{bz > 0 ? %( data-bz="#{bz}") : ''}>)
      end
      if attrs.match?(/\bclass\s*=\s*"\s*papyru-map\s*"/i)   # 地図：緯度・経度・倍率・ピンの名前・高さだけ残す
        lat = Float(attrs[/\bdata-lat\s*=\s*"([^"]*)"/i, 1].to_s, exception: false) rescue nil
        lng = Float(attrs[/\bdata-lng\s*=\s*"([^"]*)"/i, 1].to_s, exception: false) rescue nil
        lat = 35.6812 unless lat && lat.between?(-90, 90)
        lng = 139.7671 unless lng && lng.between?(-180, 180)
        z = attrs[/\bdata-z\s*=\s*"([0-9]{1,2})"/i, 1].to_i
        z = 15 unless z.between?(1, 19)
        mh = attrs[/\bdata-mh\s*=\s*"([0-9]{3})"/i, 1].to_i
        mh = 360 unless [240, 360, 520].include?(mh)
        mk = attrs[/\bdata-mk\s*=\s*"([^"]*)"/i, 1].to_s.gsub(/[<>\x00-\x1f]/, '')[0, 100].to_s
        return %(<div class="papyru-map" data-lat="#{lat.round(6)}" data-lng="#{lng.round(6)}" data-z="#{z}" data-mh="#{mh}" data-mk="#{mk}">)
      end
      if attrs.match?(/\bclass\s*=\s*"\s*papyru-video\s*"/i)   # 動画：種類・動画ID（またはURL）・開始秒・縦横比だけ残す
        vp  = attrs[/\bdata-vp\s*=\s*"([^"]*)"/i, 1].to_s.downcase
        vid = CGI.unescapeHTML(attrs[/\bdata-vid\s*=\s*"([^"]*)"/i, 1].to_s)
        ok  = case vp
              when 'yt'  then vid.match?(/\A[A-Za-z0-9_-]{11}\z/)
              when 'vm'  then vid.match?(/\A[0-9]{6,12}(:[0-9a-f]{6,20})?\z/)
              when 'nc'  then vid.match?(/\A(?:sm|nm|so)?[0-9]{1,12}\z/)
              when 'mp4' then vid.length <= 500 && vid.match?(%r{\Ahttps://[^\s"'<>\\]+\.(?:mp4|webm|ogg)(?:\?[^\s"'<>\\]*)?\z}i)
              else false
              end
        return %(<div class="papyru-video">) unless ok
        vt = attrs[/\bdata-vt\s*=\s*"([0-9]{1,6})"/i, 1].to_i
        va = attrs[/\bdata-va\s*=\s*"(169|43|916)"/i, 1] || '169'
        return %(<div class="papyru-video" data-vp="#{vp}" data-vid="#{CGI.escapeHTML(vid)}"#{vt > 0 ? %( data-vt="#{vt}") : ''} data-va="#{va}">)
      end
      if attrs.match?(/\bclass\s*=\s*"\s*papyru-search\s*"/i)   # キーワード一覧：検索語だけ data-kw に残す
        kw = attrs[/\bdata-kw\s*=\s*"([^"]*)"/i, 1].to_s.gsub(/[<>\x00-\x1f]/, '')
        return %(<div class="papyru-search" data-kw="#{kw[0, 200]}">)
      end
    end
    # 字下げ：段落・見出しの class="ind1"〜"ind6" だけを残す（それ以外の属性は捨てる）
    if %w[p h1 h2 h3 div].include?(tag)
      lv = attrs[/\bclass\s*=\s*"(?:[^"]*\s)?ind([1-6])(?:\s[^"]*)?"/i, 1]
      return %(<#{tag} class="ind#{lv}">) if lv
    end
    "<#{tag}>"
  end

  # ---- 親子関係（<id>.parent に親のIDを保存。無ければ最上位） ----

  def parent_path(id)
    File.join(DATA_DIR, "#{id}.parent")
  end

  def doc_exists?(id)
    valid_name?(id.to_s) && !reserved_id?(id) && File.file?(doc_path(id))
  end

  # 親が存在しない・自分自身などの不正な値は「最上位」として扱う
  def read_parent(id)
    path = parent_path(id)
    return '' unless File.file?(path)
    pid = File.read(path, encoding: 'utf-8').strip
    (pid != id && doc_exists?(pid)) ? pid : ''
  end

  def write_parent(id, pid)
    if pid.to_s.empty?
      File.delete(parent_path(id)) if File.file?(parent_path(id))
    else
      File.write(parent_path(id), pid)
      File.chmod(0o600, parent_path(id))
    end
  end

  # ---- ステータス（<id>.status。無ければ「ステータス無し」） ----

  STATUSES = %w[draft review approved].freeze

  def status_path(id)
    File.join(DATA_DIR, "#{id}.status")
  end

  def read_status(id)
    path = status_path(id)
    return '' unless File.file?(path)
    st = File.read(path, encoding: 'utf-8').strip
    STATUSES.include?(st) ? st : ''
  end

  def write_status(id, st)
    if STATUSES.include?(st)
      File.write(status_path(id), st)
      File.chmod(0o600, status_path(id))
    elsif File.file?(status_path(id))
      File.delete(status_path(id))
    end
  end

  # ---- 絵文字アイコン（<id>.emoji に1つだけ保存。無ければアイコン無し） ----
  def emoji_path(id)
    File.join(DATA_DIR, "#{id}.emoji")
  end

  # 先頭の1文字（絵文字の組み合わせは1つとして数える）だけを取り出す。英数字・記号だけのものは使わない
  def clean_emoji(raw)
    g = raw.to_s.dup.force_encoding('UTF-8').scrub('').strip[/\A\X/].to_s
    return '' if g.empty? || g.bytesize > 32 || g.chars.none? { |c| c.ord > 0xFF }
    g.match?(/[<>&"']/) ? '' : g
  end

  def read_emoji(id)
    path = emoji_path(id)
    File.file?(path) ? clean_emoji(File.read(path, encoding: 'utf-8')) : ''
  rescue StandardError
    ''
  end

  def write_emoji(id, raw)
    e = clean_emoji(raw)
    if e.empty?
      File.delete(emoji_path(id)) if File.file?(emoji_path(id))
    else
      File.write(emoji_path(id), e)
      File.chmod(0o600, emoji_path(id))
    end
    e
  end

  # ---------- タグ（1ページに複数。<id>.tags にJSON配列で保存） ----------
  TAG_MAX = 12
  TAG_LEN = 30

  def tags_path(id)
    File.join(DATA_DIR, "#{id}.tags")
  end

  # 配列、またはカンマ／読点／改行区切りの文字列を、整えたタグの配列にする
  def normalize_tags(raw)
    Metisa::Input.tags(raw, max: TAG_MAX, len: TAG_LEN)
  end

  def read_tags(id)
    path = tags_path(id)
    return [] unless File.file?(path)
    normalize_tags(File.read(path, encoding: 'utf-8'))
  rescue StandardError
    []
  end

  def write_tags(id, raw)
    tags = normalize_tags(raw)
    if tags.empty?
      File.delete(tags_path(id)) if File.file?(tags_path(id))
    else
      File.write(tags_path(id), JSON.generate(tags))
      File.chmod(0o600, tags_path(id))
    end
    tags
  end

  # pid が id 自身、または id の子孫なら true（親に指定すると循環してしまう）
  def descendant_or_self?(pid, id)
    cur = pid
    200.times do
      return true if cur == id
      cur = read_parent(cur)
      return false if cur.empty?
    end
    true
  end

  def child_ids(id)
    Dir.glob(File.join(DATA_DIR, '*.html')).map { |f| File.basename(f, '.html') }
       .select { |cid| valid_name?(cid) && read_parent(cid) == id }
  end

  # POST は同一サイトからのリクエストのみ受け付ける（CSRF対策）。
  # ブラウザは POST に Origin を付けるので、ホストが一致しなければ拒否する。
  def same_origin?
    Metisa::Http.same_origin?
  end

  def post_only(cgi)
    Metisa::Http.post_only(cgi)
  end

  # ---- 画像（ログインしているときだけ、index.cgi 経由で配信する） ----
  IMAGES_DIR = File.join(DATA_DIR, 'images')

  # 先頭のバイト列で画像の種類を判定する（SVG など、スクリプトを含みうる形式は受け付けない）
  def image_ext(data)
    b = data.b
    return 'png'  if b.start_with?("\x89PNG\r\n\x1A\n".b)
    return 'jpg'  if b.start_with?("\xFF\xD8\xFF".b)
    return 'gif'  if b.start_with?('GIF87a'.b) || b.start_with?('GIF89a'.b)
    return 'webp' if b.bytesize > 12 && b[0, 4] == 'RIFF'.b && b[8, 4] == 'WEBP'.b
    nil
  end

  def handle_upload(cgi)
    return unless post_only(cgi)

    data = cgi['data64'].to_s.unpack1('m')
    return send_json(cgi, { ok: false, error: 'empty' }, 'BAD_REQUEST') if data.nil? || data.empty?
    return send_json(cgi, { ok: false, error: 'too large' }, 'BAD_REQUEST') if data.bytesize > MAX_IMAGE_BYTES

    ext = image_ext(data)
    return send_json(cgi, { ok: false, error: 'unsupported image type' }, 'BAD_REQUEST') unless ext

    Dir.mkdir(IMAGES_DIR, 0o700) unless Dir.exist?(IMAGES_DIR)
    name = "#{SecureRandom.hex(12)}.#{ext}"
    File.open(File.join(IMAGES_DIR, name), File::WRONLY | File::CREAT | File::EXCL, 0o600) do |f|
      f.binmode
      f.write(data)
    end
    send_json(cgi, { ok: true, name: name })
  end

  def handle_image(cgi)
    name = cgi['name'].to_s
    path = File.join(IMAGES_DIR, name)
    unless name.match?(IMAGE_NAME_RE) && File.file?(path)
      return send_json(cgi, { ok: false, error: 'not found' }, 'NOT_FOUND')
    end

    data = File.binread(path)
    $stdout.binmode
    print "Content-Type: #{IMAGE_TYPES.fetch(name[/\.(\w+)\z/, 1])}\r\n"
    print "Content-Length: #{data.bytesize}\r\n"
    print "Cache-Control: private, max-age=31536000, immutable\r\n"   # 名前はランダムで、内容は変わらない
    print "X-Content-Type-Options: nosniff\r\n"
    print "Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'\r\n"
    print "\r\n"
    print data
  end

  # ---- 更新履歴（data/history/<文書ID>/<版ID>.html と .meta） ----
  # 保存のたびに版を残す。内容もタイトルも前の版と同じなら、版は増やさない。

  HISTORY_DIR   = File.join(DATA_DIR, 'history')
  MAX_REVISIONS = 100   # 1つあたり残す版の数。超えた分は古い版から削除する

  # 変更履歴の保存は共通の Metisa::Revisions（lib/revisions.rb）
  def revisions
    @revisions ||= Metisa::Revisions.new(HISTORY_DIR, ext: 'html', max: MAX_REVISIONS)
  end

  def history_dir(id)
    revisions.dir_for(id)
  end

  # 版ID の一覧（古い順）。版ID は日時から作るので、名前順＝時間順になる
  def revision_ids(id)
    revisions.ids(id)
  end

  def read_revision_meta(id, rev)
    revisions.meta(id, rev)
  end

  def snapshot_revision(id, title, html, by, at: Time.now, note: nil)
    revisions.snapshot(id, title, html, by, at: at, note: note)
  end

  def handle_history(cgi)
    id = cgi['id'].to_s
    return send_json(cgi, { ok: false, error: 'not found' }, 'NOT_FOUND') unless doc_exists?(id)

    send_json(cgi, { ok: true, id: id, revisions: revisions.list(id) })
  end

  # 被リンク（このページを参照しているページ・チケット）。共通の Metisa::Links で調べる
  def handle_backlinks(cgi)
    id = cgi['id'].to_s
    return send_json(cgi, { ok: false, error: 'not found' }, 'NOT_FOUND') unless doc_exists?(id)

    send_json(cgi, { ok: true, id: id, links: Metisa::Links.backlinks(:wiki, id) })
  end

  def handle_revision(cgi)
    id  = cgi['id'].to_s
    rev = cgi['rev'].to_s
    unless doc_exists?(id) && valid_name?(rev) && File.file?(File.join(history_dir(id), "#{rev}.html"))
      return send_json(cgi, { ok: false, error: 'not found' }, 'NOT_FOUND')
    end
    m    = read_revision_meta(id, rev)
    html = File.read(File.join(history_dir(id), "#{rev}.html"), encoding: 'utf-8')
    send_json(cgi, { ok: true, id: id, rev: rev, title: m['title'].to_s, by: m['by'].to_s,
                     at: m['at'].to_s, note: m['note'].to_s, html: html })
  end

  def updated_text(id)
    File.mtime(doc_path(id)).strftime('%Y-%m-%d %H:%M')
  end

  # 最終更新者（最新の版を保存した人）。履歴の記録から取る。分からなければ nil
  def updater_info(id)
    last = revision_ids(id).last
    by = last ? read_revision_meta(id, last)['by'].to_s : ''
    return nil if by.empty?
    { email: by, name: Metisa::Users.display_name(by) }
  rescue StandardError
    nil
  end

  # ---- トップ画面（最近の更新）。ID「top」は専用画面でページとしては存在しない。
  #      以前の名前「home」（昔の home.html）もページとしては扱わず、一覧・検索には出さない。画面には「トップ」「ホーム」の文字は出さない ----
  HOME_ID = 'top'
  RESERVED_IDS = %w[top home].freeze

  def reserved_id?(id)
    RESERVED_IDS.include?(id.to_s)
  end

  def handle_list(cgi)
    docs = Dir.glob(File.join(DATA_DIR, '*.html')).map do |f|
      id = File.basename(f, '.html')
      next nil unless valid_name?(id) && !reserved_id?(id)
      { id: id, title: read_title(id), parent: read_parent(id), status: read_status(id), tags: read_tags(id), emoji: read_emoji(id), mtime: File.mtime(f) }
    end.compact
    docs.sort_by! { |d| -d[:mtime].to_i }
    send_json(cgi, docs.map do |d|
      { id: d[:id], title: d[:title], parent: d[:parent], status: d[:status], tags: d[:tags], emoji: d[:emoji], updated: d[:mtime].strftime('%Y-%m-%d %H:%M') }
    end)
  end

  # 文書1つ分の内容（本文・タイトル・DB表の結果など）。load の応答と、ページ表示のHTMLへの埋め込みの両方で使う
  def doc_payload(id)
    return nil unless doc_exists?(id)
    html = File.read(doc_path(id), encoding: 'utf-8')
    { ok: true, id: id, title: read_title(id), parent: read_parent(id), status: read_status(id), tags: read_tags(id), emoji: read_emoji(id), html: html,
      updated: updated_text(id), revisions: revision_ids(id).length, updater: updater_info(id), dbtables: db_tables_for(html), dbqueries: db_queries }
  end

  def handle_load(cgi)
    doc = doc_payload(cgi['id'].to_s)
    return send_json(cgi, { ok: false, error: 'not found' }, 'NOT_FOUND') unless doc
    send_json(cgi, doc)
  end

  # 親ページを変更する（pid が空なら最上位にする）
  def handle_move(cgi)
    return unless post_only(cgi)

    id  = cgi['id'].to_s
    pid = cgi['parent'].to_s
    return send_json(cgi, { ok: false, error: 'this page stays at top level' }, 'BAD_REQUEST') if reserved_id?(id) && !pid.empty?
    return send_json(cgi, { ok: false, error: 'not found' }, 'NOT_FOUND') unless doc_exists?(id)
    unless pid.empty? || doc_exists?(pid)
      return send_json(cgi, { ok: false, error: 'parent not found' }, 'BAD_REQUEST')
    end
    if !pid.empty? && descendant_or_self?(pid, id)
      return send_json(cgi, { ok: false, error: 'cannot move into itself or its descendants' }, 'BAD_REQUEST')
    end

    write_parent(id, pid)
    send_json(cgi, { ok: true, id: id, parent: pid })
  end

  # ステータスを変更する（空なら「ステータス無し」）。本文の更新ではないので、履歴は増えない
  def handle_status(cgi)
    return unless post_only(cgi)

    id = cgi['id'].to_s
    st = cgi['status'].to_s
    return send_json(cgi, { ok: false, error: 'not found' }, 'NOT_FOUND') unless doc_exists?(id)
    unless st.empty? || STATUSES.include?(st)
      return send_json(cgi, { ok: false, error: 'invalid status' }, 'BAD_REQUEST')
    end

    write_status(id, st)
    send_json(cgi, { ok: true, id: id, status: read_status(id) })
  end

  # 絵文字アイコンを設定する（空なら外す）。本文の更新ではないので、履歴は増えない
  def handle_emoji(cgi)
    return unless post_only(cgi)

    id = cgi['id'].to_s
    return send_json(cgi, { ok: false, error: 'not found' }, 'NOT_FOUND') unless valid_name?(id) && doc_exists?(id)

    send_json(cgi, { ok: true, id: id, emoji: write_emoji(id, cgi['emoji'].to_s) })
  end

  # タグを設定する（配列ごと置き換え）。本文の更新ではないので、履歴は増えない
  def handle_tags(cgi)
    return unless post_only(cgi)

    id = cgi['id'].to_s
    return send_json(cgi, { ok: false, error: 'not found' }, 'NOT_FOUND') unless valid_name?(id) && doc_exists?(id)

    tags = write_tags(id, cgi['tags'].to_s)
    send_json(cgi, { ok: true, id: id, tags: tags })
  end

  # 文書を削除する。実ファイルは data/trash/ へ移すだけで、完全には消さない。
  # 子ページは削除した文書の親（無ければ最上位）へ繰り上げる。
  def handle_delete(cgi)
    return unless post_only(cgi)

    id = cgi['id'].to_s
    return send_json(cgi, { ok: false, error: 'this page cannot be deleted' }, 'BAD_REQUEST') if reserved_id?(id)
    return send_json(cgi, { ok: false, error: 'not found' }, 'NOT_FOUND') unless doc_exists?(id)

    grand = read_parent(id)
    children = child_ids(id)
    children.each { |cid| write_parent(cid, grand) }

    # 更新履歴も、文書と一緒にゴミ箱へ移す
    Metisa::Trash.move_document(File.join(DATA_DIR, 'trash'), DATA_DIR, id, %w[html title parent status tags emoji], history_dir(id))
    send_json(cgi, { ok: true, id: id, promoted: children.size })
  end

  def handle_save(cgi, email)
    return unless post_only(cgi)

    id    = cgi['id'].to_s.strip
    title = clean_title(cgi['title'])
    # 本文はbase64で受け取る（HTMLタグを含むPOSTがWAF等に弾かれるのを避けるため）。
    # 旧形式（html パラメータ）も受け付ける。
    encoded = cgi['html64'].to_s
    raw  = encoded.empty? ? cgi['html'].to_s : encoded.unpack1('m')
    html = raw.dup.force_encoding('UTF-8').scrub

    # id が空なら新規文書としてファイル名を自動採番、指定があれば上書き保存
    new_doc = id.empty?
    if new_doc
      id = new_doc_id
    elsif !valid_name?(id)
      return send_json(cgi, { ok: false, error: 'invalid id' }, 'BAD_REQUEST')
    end
    return send_json(cgi, { ok: false, error: 'too large' }, 'BAD_REQUEST') if html.bytesize > MAX_BYTES

    clean = sanitize(html)

    # 履歴機能より前からある文書は、上書きする前に元の内容を最初の版として残す
    if !new_doc && File.file?(doc_path(id)) && revision_ids(id).empty?
      snapshot_revision(id, read_title(id), File.read(doc_path(id), encoding: 'utf-8'), '',
                        at: File.mtime(doc_path(id)), note: '履歴機能の導入前の内容')
    end

    File.write(doc_path(id), clean)
    File.write(title_path(id), title)
    File.chmod(0o600, doc_path(id))
    File.chmod(0o600, title_path(id))
    snapshot_revision(id, title, clean, email)

    # 親は新規作成のときだけ指定できる（既存文書の親変更は move を使う）
    pid = cgi['parent'].to_s
    write_parent(id, pid) if new_doc && doc_exists?(pid)
    write_status(id, cgi['status'].to_s) if new_doc   # ステータスも新規作成のときだけ（変更は status を使う）
    write_tags(id, cgi['tags'].to_s) if new_doc       # タグも新規作成のときだけ（変更は tags を使う）
    write_emoji(id, cgi['emoji'].to_s) if new_doc     # 絵文字も新規作成のときだけ（変更は emoji を使う）
    # 新規作成したページは、自動ではウォッチしない（ウォッチはページメニューから本人が選ぶ）
    unless new_doc
      Metisa::Watches.notify('wiki', id, type: 'wiki.updated', title: "ページが更新されました: #{title}",
                                        body: Metisa::Users.display_name(email) + ' が更新', actor: email, coalesce: true)
    end
    send_json(cgi, { ok: true, id: id, title: title, parent: read_parent(id), status: read_status(id), tags: read_tags(id), emoji: read_emoji(id),
                     updated: updated_text(id), revisions: revision_ids(id).length, updater: updater_info(id), dbtables: db_tables_for(clean), dbqueries: db_queries })
  end

  # ---------- DB表（dbアプリのデータを、このCGIが直接読む） ----------
  # db アプリのデータ（data/<スキーマ>/<テーブル>/…）を、ファイルとして読み取るだけ（書き込みはしない）。
  # 場所は config.json の db_data_dir（既定: このディレクトリの隣の ../db/data）。
  # wiki にログインできる人は、db に別にログインしなくても、埋め込んだSQLの結果を見られる。
  # 実行は、ページの読み込み（load）と保存（save）の中で行い、結果を応答に載せる（SQLを送るための専用リクエストは無い）。

  SqlError = Metisa::Sql::SqlError   # 共通のSQLエンジン（lib/sql.rb）の例外


  NUMBER_RE = /\A[+-]?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?\z/

  def db_data_dir
    d = config['db_data_dir'].to_s.strip
    d = File.join(BASE_DIR, '..', 'db', 'data') if d.empty?
    File.expand_path(d, BASE_DIR)
  end

  def schema_dir(s)           File.join(db_data_dir, s) end
  def schema_meta_path(s)     File.join(schema_dir(s), 'schema.json') end
  def objects_dir(s, o)       File.join(schema_dir(s), o) end
  def objects_meta_path(s, o) File.join(objects_dir(s, o), 'objects.json') end
  def items_dir(s, o)         File.join(objects_dir(s, o), 'items') end
  def item_path(s, o, id)     File.join(items_dir(s, o), "#{id}.json") end

  def schema_exists?(s)
    valid_name?(s) && File.file?(schema_meta_path(s))
  end

  def objects_exists?(s, o)
    schema_exists?(s) && valid_name?(o) && File.file?(objects_meta_path(s, o))
  end

  def read_json(path, default = nil)
    JSON.parse(File.read(path, encoding: 'utf-8'))
  rescue StandardError
    default
  end

  def item_ids(s, o)
    Dir.glob(File.join(items_dir(s, o), '*.json')).map { |f| File.basename(f, '.json') }
       .select { |n| valid_name?(n) }.sort
  end

  def read_item(s, o, id)
    it = read_json(item_path(s, o, id))
    it.is_a?(Hash) ? it : nil
  end

  # ---------- SQL（読み取り専用の SELECT だけ。自前の字句解析・構文解析で、eval などは使わない） ----------
  #
  #   SELECT 列, 列 AS 別名 | *  FROM スキーマ.テーブル
  #     [WHERE 条件]  [ORDER BY 列 [ASC|DESC], ...]  [LIMIT 件数 [OFFSET 開始位置]]
  #
  #   条件: = != <> < <= > >=   LIKE（% _ 。英字は大小を区別しない）   IN (...)   BETWEEN a AND b   IS [NOT] NULL
  #         AND / OR / NOT / ( )     値: '文字列'  数値  TRUE  FALSE  NULL
  #   列: 要素のキーまたは表示名（記号やハイフンを含むときは "…" で囲む）。
  #       システム列: _id  _created  _updated  _created_by  _updated_by
  #   空欄(NULL)は、= < > などの比較で常に偽。空欄かどうかは IS NULL / IS NOT NULL で調べる。

  # SQL を実行して、{ table:, columns:, rows:, total: } を返す。誤りは SqlError
  def run_sql(sql)
    Metisa::Sql.run(sql, self)
  end

  # DB表は、SQL を「名前付きクエリ」として、サーバー上のファイルに書いておく（ブラウザからは一切送らない）。
  #   場所: config.json の db_queries_file（既定: db_data_dir の中の queries.txt）
  #   書式: [名前] の行のあとに、SELECT 文を書く（複数行可）。# で始まる行はコメント。
  #         [members_sales]
  #         SELECT name, age FROM hr.members
  #         WHERE role = '営業' ORDER BY age DESC
  # 本文には、クエリの名前（<div class="papyru-db" data-dbq="名前">）だけを保存する。
  # 実行はここ（ページの表示・保存の処理の中）で行い、結果を応答に載せる。
  DB_MAX_WIDGETS = 20

  def db_queries_path
    f = config['db_queries_file'].to_s.strip
    f.empty? ? File.join(db_data_dir, 'queries.txt') : File.expand_path(f, BASE_DIR)
  end

  # queries.txt を読んで { 名前 => SQL } にする（ファイルが無ければ空）
  def db_queries
    path = db_queries_path
    return {} unless File.file?(path)
    out = {}
    name = nil
    buf = []
    flush = lambda do
      sql = buf.join.strip
      out[name] = sql if name && !sql.empty?
    end
    File.read(path, encoding: 'utf-8').scrub.each_line do |line|
      if (m = line.match(/\A\s*\[([A-Za-z0-9_\-]{1,50})\]\s*\z/))
        flush.call
        name = m[1]
        buf = []
      elsif name && !line.lstrip.start_with?('#')
        buf << line
      end
    end
    flush.call
    out
  rescue SystemCallError
    {}
  end

  # 本文に埋め込まれた DB表の名前を見つけて、そのSQLを実行する。戻り値: { 名前 => 結果 or { ok: false, error: … } }
  def db_tables_for(html)
    names = html.to_s.scan(/<div class="papyru-db" data-dbq="([^"]*)">/).flatten.reject(&:empty?).uniq.first(DB_MAX_WIDGETS)
    return {} if names.empty?
    queries = db_queries
    out = {}
    names.each do |name|
      sql = queries[name]
      unless sql
        out[name] = { ok: false, error: "クエリ「#{name}」が見つかりません（#{File.basename(db_queries_path)} に [#{name}] の見出しとSELECT文を書いてください）" }
        next
      end
      begin
        unless File.directory?(db_data_dir)
          raise SqlError, 'db のデータが見つかりません。config.json の db_data_dir を確認してください'
        end
        out[name] = run_sql(sql).merge(ok: true)
      rescue SqlError => e
        out[name] = { ok: false, error: e.message }
      rescue StandardError => e
        warn "[wiki] db table: #{e.class}: #{e.message}"
        out[name] = { ok: false, error: 'SQLを実行できませんでした' }
      end
    end
    out
  end

  # ---------- 画面 ----------

  LOGIN_PAGE = <<~'HTML'
  <!DOCTYPE html>
  <html lang="ja">
  <head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>wiki - ログイン</title>
  {{ICONS}}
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
    <h1>wiki</h1>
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
  <title>wiki</title>
  {{ICONS}}
  <style>
    * { box-sizing: border-box; }
    [hidden] { display: none !important; }
    html, body { height: 100%; }
    body { margin: 0; display: flex; flex-direction: column; font-family: -apple-system, "Hiragino Sans", "Noto Sans JP", sans-serif; background: var(--m-page,#f2f3f5); color: #222; }

    /* 右からスライドして出るメニュー */
    .fmtgroup { display: contents; }

    .layout { flex: 1; min-height: 0; display: flex; position: relative; }

    /* サイドバー（文書一覧） */
    #sidebar { flex: none; width: 260px; background: var(--m-surface,#fff); border-right: 1px solid var(--m-line,#ddd); display: flex; flex-direction: column; min-height: 0; }
    body.side-closed #sidebar { display: none; }
    .side-head { padding: 10px; border-bottom: 1px solid var(--m-line,#eee); }
    .side-head input { width: 100%; font: inherit; font-size: 14px; padding: 6px 9px; border: 1px solid #bbb; border-radius: 4px; }
    #doclist, #picklist { list-style: none; margin: 0; padding: 0; overflow-y: auto; }
    #doclist { flex: 1; }
    #histlist { list-style: none; margin: 0; padding: 0; overflow-y: auto; }
    #doclist li button, #picklist li button, #histlist li button { display: block; width: 100%; text-align: left; font: inherit; background: transparent; border: 0; border-bottom: 1px solid #f0f0f0; padding: 9px 12px; cursor: pointer; }
    #doclist { padding: 6px 0; }
    #doclist li button.doc { border-bottom: 0; padding: 7px 12px 7px 4px; color: inherit; }
    #doclist li button.doc .t { font-size: 14px; }
    #doclist li button:hover, #picklist li button:hover, #histlist li button:hover { background: var(--m-page,#f3f6fd); }
    #doclist li button.active, #histlist li button.active { background: var(--m-ac-bg,#e3ecff); font-weight: bold; }
    .doc .t { display: block; font-size: 14px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .st { display: inline-block; font-size: 10px; line-height: 1.5; padding: 0 6px; margin-left: 6px; border-radius: 8px; font-weight: bold; vertical-align: 1px; }
    .st-draft { background: #e6e8ec; color: #555; }
    .st-review { background: #fff1d6; color: #9a5b00; }
    .st-approved { background: #dcf3e1; color: #17743a; }
    #docStatus { font: inherit; font-size: 12px; padding: 2px 6px; margin-left: 2px; border-radius: 10px; border: 1px solid #c5cad3; background: #fff; color: #444; vertical-align: 1px; }
    #docStatus[data-st="draft"] { background: #e6e8ec; }
    #docStatus[data-st="review"] { background: #fff1d6; color: #9a5b00; border-color: #e8c47a; }
    #docStatus[data-st="approved"] { background: #dcf3e1; color: #17743a; border-color: #8fd0a1; }
    .doc .d { display: block; font-size: 11px; color: #888; font-weight: normal; }
    .empty { padding: 14px 12px; color: #888; font-size: 13px; }
    /* 親子ツリー：トグル＋文書ボタンを横に並べ、深さに応じて字下げする */
    #doclist li { display: flex; align-items: stretch; }
    #doclist li .tog, #doclist li .tog-space { flex: none; width: 24px; padding: 0; border: 0; background: transparent; color: #888; font-size: 10px; }
    #doclist li .tog { cursor: pointer; }
    #doclist li .tog:hover { background: var(--m-page,#f3f6fd); }
    #doclist li button.doc { flex: 1; min-width: 0; }
    .doc .p { display: block; font-size: 11px; color: #888; font-weight: normal; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .doc .n { font-size: 11px; color: #888; font-weight: normal; margin-left: 4px; }

    main { flex: 1; min-width: 0; overflow-y: auto; }
    .toolbars { position: sticky; top: 0; z-index: 5; }
    .bar { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; padding: 8px 14px; background: var(--m-surface,#fff); border-bottom: 1px solid var(--m-line,#ddd); }
    .bar button { font: inherit; font-size: 14px; padding: 5px 9px; border: 1px solid #bbb; border-radius: 4px; background: #fafafa; cursor: pointer; }
    .bar button:hover { background: #eee; }
    .bar .primary { background: var(--m-ac,#2f6fed); color: #fff; border-color: var(--m-ac,#2f6fed); }
    .bar .danger { color: #b3261e; border-color: #e0a8a4; }
    .bar .danger:hover { background: #fdeceb; }
    .bar button:disabled { opacity: .45; cursor: default; }
    .bar select { font: inherit; font-size: 14px; padding: 5px 6px; border: 1px solid #bbb; border-radius: 4px; background: #fafafa; cursor: pointer; }
    /* タブ：書式 / 挿入 / 表 / ウィジェット */
    #tabbar { gap: 10px; }
    .tabs { display: flex; gap: 2px; flex: 0 0 auto; }
    .bar .tabs button.tab { border: none; border-bottom: 3px solid transparent; border-radius: 4px 4px 0 0; background: transparent; padding: 5px 12px; color: #555; font-weight: bold; }
    .bar .tabs button.tab:hover { background: #f1f3f6; }
    .bar .tabs button.tab[aria-selected="true"] { color: var(--m-ac,#2f6fed); border-bottom-color: var(--m-ac,#2f6fed); background: var(--m-ac-bg,#eef3ff); }
    .tabpanel { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; min-width: 0; }
    .tabpanel[hidden] { display: none; }
    .bar .sep { width: 1px; height: 22px; background: #ccc; margin: 0 4px; }
    .crumbs { display: flex; flex-wrap: wrap; align-items: center; gap: 2px 6px; padding: 5px 14px; background: var(--m-surface,#f7f8fa); border-bottom: 1px solid var(--m-line,#ddd); font-size: 13px; color: #555; }
    .crumbs button { font: inherit; border: 0; background: transparent; color: var(--m-ac-tx,#1a5fd1); cursor: pointer; padding: 0; text-decoration: underline; max-width: 220px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .crumbs .cur { color: #222; font-weight: bold; max-width: 260px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    /* メッセージ（「開きました：Home」など）は、画面の下にポップアップして、数秒で消える（スマホ・PC共通） */
    #status { display: none; position: fixed; left: 50%; bottom: 14px; transform: translateX(-50%); width: max-content; max-width: min(560px, calc(100vw - 20px)); z-index: 40; margin: 0;
      padding: 9px 14px; background: rgba(35,40,52,.94); color: #fff; border-radius: 8px;
      font-size: 13px; line-height: 1.5; pointer-events: none; box-shadow: 0 2px 10px rgba(0,0,0,.25); }
    #status.show:not(:empty) { display: block; }
    #status.err { background: #b3261e; color: #fff; }

    /* 本文：縁（枠・角丸・外側の余白）は無くして画面いっぱいに使い、内側の余白だけ残す */
    #editor { max-width: none; margin: 0; min-height: 70vh; background: #fff; padding: 28px 48px 96px; border: 0; border-radius: 0; line-height: 1.8; outline: none; }
    /* タイトル行：先頭は必ず見出し1。下には、ステータス・更新日時の行（#titlemeta）を浮かせて置くための余白をあける */
    #editor > h1:first-child { margin: 0 0 var(--tm-gap, 40px); padding-right: 150px; font-size: 1.9em; }
    body.mode-edit #editor > h1:first-child:empty::before, body.mode-edit #editor > h1:first-child:has(> br:only-child)::before { content: 'タイトル'; color: #b3b8c0; font-weight: 400; pointer-events: none; }
    main { position: relative; }
    /* パンくずリストは、本文のタイトルの上に出す */
    .crumbs.crumbs-top { background: #fff; border: 0; padding: 16px 48px 0; margin: 0; }
    .crumbs.crumbs-top[hidden] { display: none; }
    .crumbs.crumbs-top + .pagetools + .titlemeta + #editor, #crumbs:not([hidden]) ~ #editor { padding-top: 12px; }
    [hidden].pagetools, [hidden].titlemeta, .pagemenu[hidden] { display: none !important; }
    .pagetools { position: absolute; z-index: 4; display: flex; align-items: center; gap: 6px; }
    .pagetools > button { height: 32px; padding: 0 14px; border: 1px solid #cfd3d8; border-radius: 16px; background: #fff; color: #333; font: inherit; font-size: 13px; line-height: 1; cursor: pointer; box-shadow: 0 1px 4px rgba(0,0,0,.14); }
    .pagetools > button:hover { background: #f2f3f5; }
    .pagetools > button.primary { background: var(--m-ac,#2f6fed); border-color: var(--m-ac,#2f6fed); color: #fff; font-weight: 700; }
    .pagetools > button.primary:hover { background: var(--m-ac-dk,#2760d3); }
    .pagetools > .pt-menu { width: 32px; padding: 0; font-size: 20px; padding-bottom: 5px; }
    .pagemenu { position: absolute; top: 38px; right: 0; min-width: 220px; padding: 6px; background: #fff; border: 1px solid #dcdfe3; border-radius: 10px; box-shadow: 0 8px 24px rgba(20,24,32,.18); }
    .pm-item { display: block; width: 100%; padding: 8px 12px; border: 0; border-radius: 7px; background: transparent; color: #25282d; font: inherit; font-size: 13px; text-align: left; cursor: pointer; white-space: nowrap; }
    .pm-item:hover:not(:disabled), .pm-item:focus-visible { background: #f2f3f5; outline: none; }
    .pm-item:disabled { opacity: .4; cursor: default; }
    .pm-item.danger { color: #b3261e; }
    .pm-item.danger:hover:not(:disabled) { background: #fdeceb; }
    .pm-sub { display: flex !important; padding: 0 12px 6px 28px; }
    .pm-info { display: flex; justify-content: space-between; gap: 14px; margin-top: 4px; padding: 8px 12px 4px; border-top: 1px solid #eceef0; font-size: 11px; color: #7a828c; }
    .pm-slot { display: block; }
    #pageMenu #metisa-watch-slot { display: block; }
    #pageMenu #metisa-watch-slot:not(:has(> #metisa-watch:not([hidden]))) { display: none; }
    #pageMenu .metisa-watch { display: block; width: 100%; height: auto; margin: 0; padding: 8px 12px; border: 0; border-radius: 7px; background: transparent; color: #25282d; font-size: 13px; font-weight: 400; text-align: left; }
    #pageMenu .metisa-watch:hover { background: #f2f3f5; }
    #pageMenu .metisa-watch.is-on { background: var(--m-ac-bg,#eef2fb); color: var(--m-ac-tx,#2f6fed); font-weight: 700; }
    .titlemeta { position: absolute; z-index: 3; display: flex; flex-wrap: wrap; align-items: center; gap: 6px 8px; min-height: 24px; font-size: 12px; color: #6b7280; }
    .titlemeta > * { white-space: nowrap; }
    .tm-tag { display: inline-flex; align-items: center; height: 22px; border-radius: 11px; background: var(--m-ac-bg,#eef2fb); color: var(--m-ac-tx,#2f6fed); font-size: 12px; line-height: 1; }
    .tm-tag .tg { border: 0; background: transparent; color: inherit; font: inherit; padding: 0 4px 0 9px; height: 22px; cursor: pointer; border-radius: 11px 0 0 11px; max-width: 220px; overflow: hidden; text-overflow: ellipsis; }
    .tm-tag .tg:hover { text-decoration: underline; }
    .tm-tag .x { border: 0; background: transparent; color: inherit; font: inherit; padding: 0 8px 0 2px; height: 22px; cursor: pointer; opacity: .55; border-radius: 0 11px 11px 0; }
    .tm-tag .x:hover { opacity: 1; }
    /* 絵文字アイコン：ページ上部（Feed のアイコンのような丸角のタイル）／ツリーの行頭／選択ポップアップ */
    .pageicon { position: absolute; z-index: 3; width: 40px; height: 40px; border-radius: 10px; background: var(--m-surface,#f4f5f7); border: 1px solid var(--m-line,#e3e5e8);
      display: flex; align-items: center; justify-content: center; font-size: 24px; line-height: 1; }
    .pageicon[hidden] { display: none; }
    .tm-emoji { min-width: 24px; height: 24px; padding: 0 4px; border: 1px dashed #c3c8cf; border-radius: 8px; background: transparent; font-size: 14px; line-height: 1; cursor: pointer; color: #9aa1ab; }
    .tm-emoji.has { border: 1px solid var(--m-line,#e3e5e8); background: var(--m-surface,#f4f5f7); color: inherit; }
    .tm-emoji:hover { background: #f2f3f5; }
    .doc .ic { flex: none; width: 20px; height: 20px; margin-right: 6px; border-radius: 5px; background: var(--m-surface,#f4f5f7); display: inline-flex; align-items: center; justify-content: center; font-size: 13px; line-height: 1; }
    #doclist li button.doc.has-ic { display: flex; align-items: center; }
    #doclist li button.doc.has-ic .t { flex: 1; min-width: 0; }
    .emoji-pop { position: fixed; z-index: 60; width: 300px; max-width: calc(100vw - 16px); background: #fff; border: 1px solid #d9dce0; border-radius: 10px; box-shadow: 0 6px 24px rgba(0,0,0,.2); padding: 8px; }
    .emoji-pop[hidden] { display: none; }
    .emoji-grid { display: grid; grid-template-columns: repeat(8, 1fr); gap: 2px; max-height: 210px; overflow-y: auto; }
    .emoji-grid button { font-size: 20px; line-height: 1; padding: 5px 0; border: 0; border-radius: 6px; background: transparent; cursor: pointer; }
    .emoji-grid button:hover, .emoji-grid button.sel { background: #eceef1; }
    .emoji-row { display: flex; gap: 6px; margin-top: 8px; }
    .emoji-row input { flex: 1; min-width: 0; font: inherit; font-size: 15px; padding: 5px 8px; border: 1px solid #c3c8cf; border-radius: 6px; }
    .emoji-row button { font: inherit; font-size: 13px; padding: 4px 10px; border: 1px solid #c3c8cf; border-radius: 6px; background: #fafafa; cursor: pointer; }
    @media (max-width: 720px) { .pageicon { display: none; } }
    .tm-tagadd { height: 22px; padding: 0 9px; border: 1px dashed #c3c8cf; border-radius: 11px; background: transparent; color: #6b7280; font: inherit; font-size: 12px; line-height: 1; cursor: pointer; }
    .tm-tagadd:hover { background: #f2f3f5; color: #333; }
    .tm-taginput { height: 22px; width: 130px; padding: 0 8px; border: 1px solid var(--m-ac,#2f6fed); border-radius: 11px; font: inherit; font-size: 12px; outline: none; box-sizing: border-box; }
    .titlemeta [hidden] { display: none !important; }
    .titlemeta #docStatus { margin: 0; padding: 1px 6px; font-size: 11px; }
    .tm-av { display: inline-grid; place-items: center; width: 20px; height: 20px; border-radius: 50%; background: var(--m-ac,#2f6fed); color: #fff; font-size: 11px; font-weight: 700; line-height: 1; cursor: default; }
    #editor h1, #editor h2, #editor h3 { line-height: 1.3; }
    #editor blockquote { margin: 0; padding-left: 12px; border-left: 4px solid #ccc; color: #555; }
    #editor code, #histview code { background: #f1f3f5; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, 'Noto Sans Mono CJK JP', 'Noto Sans Mono', monospace; font-size: .92em; padding: 1px 4px; border-radius: 3px; }
    #editor pre, #histview pre { margin: 12px 0; padding: 12px 14px; background: #f6f8fa; border: 1px solid #e1e4ea; border-radius: 6px;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, 'Noto Sans Mono CJK JP', 'Noto Sans Mono', monospace;
      font-size: 13.5px; line-height: 1.6; white-space: pre; tab-size: 4; overflow-x: auto; max-width: 100%; }
    #editor pre code, #histview pre code { background: none; padding: 0; font-size: inherit; }
    #editor h1 { font-size: 1.8em; margin: .8em 0 .4em; }
    #editor h2 { font-size: 1.45em; margin: .8em 0 .4em; }
    #editor h3 { font-size: 1.2em; margin: .8em 0 .4em; }
    #editor .ind1, #histview .ind1 { margin-left: 2em; }  #editor .ind2, #histview .ind2 { margin-left: 4em; }
    #editor .ind3, #histview .ind3 { margin-left: 6em; }  #editor .ind4, #histview .ind4 { margin-left: 8em; }
    #editor .ind5, #histview .ind5 { margin-left: 10em; } #editor .ind6, #histview .ind6 { margin-left: 12em; }
    #editor li > ul, #editor li > ol { margin: 2px 0; }
    /* 画像：幅が広いときは、本文の幅に収まるよう縮小して表示する（縦横比はそのまま） */
    #editor img, #histview img { max-width: 100%; width: auto; height: auto; object-fit: contain;
      box-sizing: border-box; border-radius: 3px; vertical-align: bottom; }
    /* 表のセルの中など、% の上限が効かない場所でも、本文の幅を超えないようにする */
    #editor, #histview { container-type: inline-size; }
    @supports (max-width: 1cqw) {
      #editor img, #histview img { max-width: min(100%, 100cqw); }
      #editor td img, #editor th img, #histview td img, #histview th img { max-width: min(100%, calc(100cqw - 24px)); }
    }
    #editor img[data-al], #histview img[data-al] { display: block; }
    #editor img[data-al="left"], #histview img[data-al="left"] { margin: 6px auto 6px 0; }
    #editor img[data-al="center"], #histview img[data-al="center"] { margin: 6px auto; }
    #editor img[data-al="right"], #histview img[data-al="right"] { margin: 6px 0 6px auto; }
    body.mode-edit #editor img[data-img] { cursor: pointer; }
    #editor img.img-sel { outline: 2px solid var(--m-ac,#2f6fed); outline-offset: 2px; }
    #imgbar[hidden], #imghandle[hidden] { display: none; }
    #imgbar { position: fixed; z-index: 50; display: flex; align-items: center; gap: 4px; background: #2f3640; color: #fff; padding: 5px 7px;
      border-radius: 8px; box-shadow: 0 3px 14px rgba(0,0,0,.3); font-size: 12px; max-width: calc(100vw - 16px); overflow-x: auto; }
    #imgbar button { font: inherit; font-size: 12px; background: #444d5a; color: #fff; border: 1px solid #667; border-radius: 5px; padding: 3px 8px; cursor: pointer; white-space: nowrap; }
    #imgbar button.on { background: var(--m-ac,#2f6fed); border-color: var(--m-ac,#2f6fed); }
    #imgbar .isep { width: 1px; height: 18px; background: #667; margin: 0 2px; }
    #imgbar input { width: 58px; font: inherit; font-size: 12px; padding: 2px 4px; border-radius: 4px; border: 1px solid #667; }
    #imghandle { position: fixed; z-index: 51; width: 14px; height: 14px; background: var(--m-ac,#2f6fed); border: 2px solid #fff; border-radius: 3px;
      cursor: nwse-resize; touch-action: none; box-shadow: 0 0 3px rgba(0,0,0,.5); }
    #lightbox { position: fixed; inset: 0; z-index: 200; background: rgba(0,0,0,.84); display: flex; flex-direction: column; align-items: center;
      justify-content: center; gap: 10px; cursor: zoom-out; }
    #lightbox img { background: #fff; border-radius: 4px; box-shadow: 0 6px 30px rgba(0,0,0,.5); max-width: none; max-height: none; }
    #lightbox .lbbar { color: #fff; font-size: 13px; display: flex; gap: 14px; align-items: center; }
    #lightbox .lbbar a { color: var(--m-ac-bd,#bcd2ff); }
    #lightbox .lbx { position: absolute; top: 10px; right: 14px; font-size: 26px; color: #fff; background: none; border: none; cursor: pointer; }
    #editor img[data-img]:not([src]) { min-width: 40px; min-height: 24px; background: #eee; }
    body.mode-view #editor img { cursor: zoom-in; }
    .papyru-children, .papyru-children-all, .papyru-toc, .papyru-toc-1, .papyru-toc-2, .papyru-search { border: 1px solid #d5dbe6; border-left: 4px solid #5b8def; background: #f6f8fc;
      border-radius: 4px; padding: 8px 12px; margin: 12px 0; user-select: none; }
    #histview .papyru-children:empty::before, #histview .papyru-children-all:empty::before {
      content: '［子ページ一覧を埋め込み］'; color: #667; font-size: 13px; }
    #histview .papyru-toc:empty::before, #histview .papyru-toc-1:empty::before, #histview .papyru-toc-2:empty::before {
      content: '［目次を埋め込み］'; color: #667; font-size: 13px; }
    #histview .papyru-search:empty::before { content: '［キーワード一覧を埋め込み］'; color: #667; font-size: 13px; }
    /* DB表（dbアプリのテーブルをSQLで表示）。<table> は使わず、div で表を作る（表の編集機能と干渉しないため） */
    .papyru-db { border: 1px solid #d5dbe6; border-left: 4px solid #2a8735; background: #f7fbf8; border-radius: 4px; padding: 8px 12px; margin: 12px 0; }
    .papyru-board { border: 1px solid #d5dbe6; border-left: 4px solid #8a5bd6; background: #faf8fe; border-radius: 4px; padding: 8px 12px; margin: 12px 0; }
    #histview .papyru-board:empty::before { content: '［ホワイトボードを埋め込み］'; color: #667; font-size: 13px; }
    /* チケットのプロジェクト（一覧・ボード・タイムラインを切り替えて表示） */
    .papyru-tkproj { border: 1px solid #d5dbe6; border-left: 4px solid #2f6fed; background: #f8faff; border-radius: 4px; padding: 8px 12px; margin: 12px 0; }
    #histview .papyru-tkproj:empty::before { content: '［チケットのプロジェクトを埋め込み］'; color: #667; font-size: 13px; }
    .papyru-tkproj .pc-head { flex-wrap: wrap; gap: 4px 8px; }
    .papyru-tkproj .pc-head > span { white-space: nowrap; }
    .papyru-tkproj .pc-ctl { flex-wrap: wrap; row-gap: 4px; }
    .papyru-tkproj .pc-ctl button, .papyru-tkproj .pc-ctl a { white-space: nowrap; }
    .pct-views { display: inline-flex; border: 1px solid #c9d0dc; border-radius: 99px; overflow: hidden; background: #fff; }
    .pct-views button { border: 0 !important; border-radius: 0 !important; background: transparent; color: #4a525b; padding: 2px 10px !important; cursor: pointer; }
    .pct-views button.on { background: var(--m-ac,#2f6fed); color: #fff; }
    .pct-note { padding: 10px 2px; color: #667; font-size: 13px; }
    .pct-note a { color: var(--m-ac-tx,#1a5fd1); }
    .pct-note.err { color: #b3261e; }
    .pct-sum { font-size: 12px; font-weight: normal; color: #667; }
    .pct-hide { font-size: 12px; font-weight: normal; color: #4a525b; display: inline-flex; align-items: center; gap: 3px; cursor: pointer; white-space: nowrap; }
    .pct-st { display: inline-block; font-size: 11px; font-weight: bold; padding: 1px 8px; border-radius: 99px; white-space: nowrap; color: #4a525b; background: #e9ecf1; }
    .pct-st[data-st="doing"] { background: var(--m-ac-bg,#eaf1ff); color: var(--m-ac-tx,#1a5fd1); }
    .pct-st[data-st="review"] { background: #fff4de; color: #9a5b00; }
    .pct-st[data-st="done"] { background: #e6f5e9; color: #1f6b2b; }
    .pct-id { font-size: 12px; color: #667; white-space: nowrap; }
    .pct-pr { font-size: 11px; font-weight: bold; }
    a.pct-t { color: inherit; text-decoration: none; }
    a.pct-t:hover { color: var(--m-ac-tx,#1a5fd1); text-decoration: underline; }
    .pct-list { display: flex; flex-direction: column; background: #fff; border: 1px solid #e0e4ea; border-radius: 6px; }
    .pct-row { display: flex; align-items: center; gap: 10px; padding: 6px 10px; border-top: 1px solid #eef0f3; font-size: 14px; line-height: 1.5; }
    .pct-row:first-child { border-top: 0; }
    .pct-row .pct-t { flex: 1 1 auto; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .pct-row.done .pct-t { color: #888; text-decoration: line-through; }
    .pct-meta { font-size: 12px; color: #667; white-space: nowrap; }
    .pct-board { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 8px; align-items: start; }
    .pct-col { background: #eef1f6; border-radius: 6px; padding: 6px; min-width: 0; }
    .pct-col h4 { margin: 0 0 6px; font-size: 12px; color: #4a525b; display: flex; justify-content: space-between; }
    .pct-card { display: block; background: #fff; border: 1px solid #dfe3ea; border-radius: 5px; padding: 6px 8px; margin-bottom: 6px; font-size: 13px; line-height: 1.45; color: inherit; text-decoration: none; }
    .pct-card:hover { border-color: var(--m-ac,#2f6fed); }
    .pct-card .pct-ct { display: block; margin: 2px 0; word-break: break-word; }
    .pct-card .pct-meta { display: flex; justify-content: space-between; gap: 6px; }
    .pct-tl { overflow-x: auto; background: #fff; border: 1px solid #e0e4ea; border-radius: 6px; }
    .pct-tlin { min-width: 640px; }
    .pct-tr { display: flex; align-items: center; border-top: 1px solid #eef0f3; font-size: 13px; }
    .pct-tr:first-child { border-top: 0; }
    .pct-tr .pct-lb { flex: 0 0 170px; min-width: 0; padding: 4px 8px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; position: sticky; left: 0; background: #fff; z-index: 1; border-right: 1px solid #eef0f3; }
    .pct-tr .pct-tk { flex: 1 1 auto; position: relative; height: 26px; }
    .pct-bar { position: absolute; top: 6px; height: 14px; border-radius: 7px; background: #9aa3b2; min-width: 6px; }
    .pct-bar[data-st="doing"] { background: var(--m-ac,#2f6fed); } .pct-bar[data-st="review"] { background: #e08a00; } .pct-bar[data-st="done"] { background: #2a8735; }
    .pct-today { position: absolute; top: 0; bottom: 0; width: 0; border-left: 2px solid #e5493a; opacity: .6; pointer-events: none; }
    .pct-mon { position: absolute; top: 0; bottom: 0; border-left: 1px solid #e3e6eb; padding-left: 3px; font-size: 11px; color: #667; white-space: nowrap; }
    .pct-tr.hd { background: #f4f6f9; } .pct-tr.hd .pct-tk { height: 22px; } .pct-tr.hd .pct-lb { background: #f4f6f9; color: #667; font-size: 12px; }
    @media (max-width: 720px) {
      .pct-board { grid-template-columns: 1fr; }
      .pct-row { flex-wrap: wrap; gap: 2px 8px; } .pct-row .pct-t { flex: 1 1 100%; order: 3; white-space: normal; }
      .pct-tr .pct-lb { flex-basis: 110px; }
    }
    /* 地図（Leaflet + OpenStreetMap） */
    .papyru-map { border: 1px solid #d5dbe6; border-left: 4px solid #e08a1e; background: #fffaf2; border-radius: 4px; padding: 8px 12px; margin: 12px 0; }
    #histview .papyru-map:empty::before { content: '［地図を埋め込み］'; color: #667; font-size: 13px; }
    /* 動画（YouTube・Vimeo・ニコニコ動画・mp4など） */
    .papyru-video { border: 1px solid #d5dbe6; border-left: 4px solid #d6403a; background: #fdf8f7; border-radius: 4px; padding: 8px 12px; margin: 12px 0; }
    #histview .papyru-video:empty::before { content: '［動画を埋め込み］'; color: #667; font-size: 13px; }
    .pcv-bar { display: flex; gap: 6px; flex-wrap: wrap; align-items: center; margin: 4px 0 8px; }
    .pcv-bar input[type=text] { flex: 1 1 240px; min-width: 0; padding: 5px 8px; border: 1px solid #bbb; border-radius: 4px; font: inherit; background: #fff; color: #222; }
    .pcv-bar button, .pcv-bar select { font: inherit; font-size: 12px; padding: 4px 8px; }
    .pcv-st { font-size: 12px; color: #a1342f; }
    .pcv-box { position: relative; width: 100%; max-width: 100%; margin: 0 auto; background: #000; border-radius: 4px; overflow: hidden; }
    .pcv-box.a169 { aspect-ratio: 16 / 9; } .pcv-box.a43 { aspect-ratio: 4 / 3; } .pcv-box.a916 { aspect-ratio: 9 / 16; max-width: 360px; }
    .pcv-box iframe, .pcv-box video { position: absolute; inset: 0; width: 100%; height: 100%; border: 0; display: block; background: #000; }
    .pcv-empty { padding: 18px 8px; color: #8a6a67; font-size: 13px; text-align: center; background: transparent; }
    .pcv-print { display: none; }
    .pcm-bar { display: flex; gap: 6px; flex-wrap: wrap; align-items: center; margin: 4px 0 8px; }
    .pcm-bar input[type=text] { flex: 1 1 200px; min-width: 0; padding: 5px 8px; border: 1px solid #bbb; border-radius: 4px; font: inherit; background: #fff; color: #222; }
    .pcm-bar button, .pcm-bar select { font: inherit; font-size: 12px; padding: 4px 8px; }
    .pcm-st { font-size: 12px; color: #7a5a16; }
    .pcm-snap { display: none; }
    .pcm-map { width: 100%; border: 1px solid #dde2ea; border-radius: 4px; background: #e8ecef; position: relative; z-index: 0; }
    body.mode-edit .pcm-map { cursor: crosshair; }
    .pcm-note { padding: 14px; color: #667; font-size: 13px; text-align: center; }
    .pc-bsel { display: block; margin: 4px 0 6px; padding: 5px 8px; border: 1px solid #bbb; border-radius: 4px; background: #fff; color: #222; font: inherit; max-width: 100%; }
    .pcb-out { background: #fff; border: 1px solid #dde2ea; border-radius: 4px; overflow: auto; max-height: 560px; user-select: none; text-align: center; }
    .pcb-out svg { display: block; max-width: 100%; height: auto; margin: 0 auto; cursor: zoom-in; }
    .pcb-out.zoomed { text-align: left; cursor: grab; }
    .pcb-out.zoomed svg { max-width: none; margin: 0; }
    .pcb-out.panning { cursor: grabbing; }
    .pcb-zoom { display: inline-flex; align-items: center; gap: 2px; margin-right: 10px; }
    .pcb-zoom button { min-width: 28px; }
    .pcb-zoom .pcb-pct { min-width: 46px; text-align: center; font-size: 12px; color: #445; font-variant-numeric: tabular-nums; }
    body.mode-edit .pcb-out svg { cursor: default; }
    .pcb-note { padding: 14px; color: #667; font-size: 13px; text-align: left; }
    .pcb-note a { color: var(--m-ac-tx,#1a5fd1); }
    .pcb-err { padding: 14px; color: #b3261e; font-size: 13px; text-align: left; }
    .pcb-open { font-size: 12px; color: var(--m-ac-tx,#1a5fd1); text-decoration: none; margin-right: 8px; }
    #histview .papyru-db:empty::before { content: '［DB表を埋め込み］'; color: #667; font-size: 13px; }
    .pc-dbsel { display: block; margin: 4px 0 6px; padding: 5px 8px; border: 1px solid #bbb; border-radius: 4px; background: #fff; color: #222; font: inherit; max-width: 100%; }
    .pc-sqlview { margin: 0 0 6px; padding: 6px 8px; border: 1px dashed #bcd; border-radius: 4px; background: #fff; color: #456; white-space: pre-wrap; overflow-wrap: anywhere;
      font: 12px/1.5 ui-monospace, SFMono-Regular, Menlo, Consolas, 'Noto Sans Mono CJK JP', monospace; user-select: text; }
    .pcdb-wrap { overflow: auto; max-height: 480px; background: #fff; border: 1px solid #dde2ea; border-radius: 4px; user-select: text; }
    .pcdb { display: table; border-collapse: collapse; min-width: 100%; font-size: 14px; line-height: 1.5; }
    .pcdb-r { display: table-row; }
    .pcdb-c { display: table-cell; padding: 5px 10px; border-bottom: 1px solid #eee; max-width: 32em; white-space: pre-wrap; overflow-wrap: anywhere; vertical-align: top; }
    .pcdb-c.num { text-align: right; font-variant-numeric: tabular-nums; white-space: nowrap; }
    .pcdb-c.bool { text-align: center; color: #17743a; font-weight: bold; }
    .pcdb-h .pcdb-c { position: sticky; top: 0; background: #f1f3f6; font-weight: bold; font-size: 12px; color: #444; white-space: nowrap; }
    .pcdb-foot { display: flex; gap: 10px; align-items: center; margin-top: 4px; font-size: 12px; color: #667; }
    .pcdb-open { font: inherit; font-size: 12px; border: 0; background: transparent; color: var(--m-ac-tx,#1a5fd1); text-decoration: underline; cursor: pointer; padding: 0; }
    .pcdb-err { color: #b3261e; font-size: 13px; white-space: pre-wrap; }
    .pcdb-note { color: #888; font-size: 13px; }
    .pc-kw { font: inherit; font-size: 12px; padding: 1px 6px; width: 12em; max-width: 40vw; }
    .pc-head { display: flex; align-items: center; gap: 8px; font-size: 13px; font-weight: bold; color: #47536b; margin-bottom: 4px; }
    .pc-ctl { margin-left: auto; display: flex; gap: 6px; align-items: center; }
    .pc-ctl select, .pc-ctl button { font: inherit; font-size: 12px; padding: 1px 6px; }
    .pc-row { padding: 2px 0; line-height: 1.6; }
    .pc-item { color: var(--m-ac-tx,#1a5fd1); cursor: pointer; border-radius: 3px; text-decoration: none; }
    .pc-item::before { content: '▸ '; color: #8a94a8; }
    .pc-item:hover, .pc-item:focus-visible { text-decoration: underline; outline: none; }
    .pc-empty { color: #888; font-size: 13px; }
    #editor a { color: var(--m-ac-tx,#1a5fd1); text-decoration: underline; cursor: pointer; }
    #editor table, #histview table { border-collapse: collapse; margin: 12px 0; max-width: 100%; }
    #editor th, #editor td, #histview th, #histview td { border: 1px solid #bbb; padding: 6px 10px; min-width: 60px; vertical-align: top; line-height: 1.6; }
    #editor th, #histview th { background: #f1f3f6; text-align: left; }
    #editor s, #histview s { text-decoration: line-through; color: #777; }
    #histview h1 { font-size: 1.8em; } #histview h2 { font-size: 1.45em; } #histview h3 { font-size: 1.2em; }
    a.papyru-ticket { background: #f1f2f5; border: 1px solid #cfd3db; border-radius: 4px; padding: 0 6px; text-decoration: none; color: var(--m-ac-tx,#1a3d8f); white-space: nowrap; }
    a.papyru-ticket[data-st="todo"] { border-left: 4px solid #9aa3b2; }
    a.papyru-ticket[data-st="doing"] { border-left: 4px solid var(--m-ac,#2f6fed); background: var(--m-ac-bg,#eaf1ff); }
    a.papyru-ticket[data-st="review"] { border-left: 4px solid #e08a00; background: #fff4de; }
    a.papyru-ticket[data-st="done"] { border-left: 4px solid #2a8735; background: #e6f5e9; }
    #editor a[href^="#doc="] { background: var(--m-ac-bg,#eaf2ff); border-radius: 3px; padding: 0 2px; text-decoration: none; border-bottom: 1px solid var(--m-ac-tx,#1a5fd1); }

    /* 表示モード／編集モード */
    body.mode-view .edit-only { display: none !important; }
    body.mode-edit .view-only { display: none !important; }
    body.mode-view #editor { cursor: default; }
    body.mode-view #editor:focus { box-shadow: none; }
    body.mode-view #editor a { cursor: pointer; }
    body.mode-edit #editor { border-color: #f0c36d; }
    .badge { display: inline-block; font-size: 11px; padding: 1px 8px; border-radius: 10px; margin-left: 6px; background: var(--m-ac-bg,#e3ecff); color: var(--m-ac-tx,#1a5fd1); vertical-align: 1px; }
    body.mode-edit .badge { background: #fff1d6; color: #9a5b00; }
    .meta { color: #777; }
    /* 表示するものが無いときは、高さを0に畳む（スマホのメッセージ表示は fixed なので、親が隠れていても出せるようにする） */
    #docmeta.collapsed { height: 0; padding: 0; border: 0; overflow: visible; visibility: hidden; }
    #docmeta.collapsed #status { visibility: visible; }
    #docmeta #status { margin-left: auto; }

    /* 更新履歴ダイアログ */
    #histdlg { position: fixed; inset: 0; z-index: 40; background: rgba(0,0,0,.35); display: flex; align-items: center; justify-content: center; padding: 16px; }
    .hist-box { background: #fff; width: 900px; max-width: 100%; height: 82vh; border-radius: 8px; display: flex; flex-direction: column; padding: 14px; gap: 10px; }
    .hist-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
    .hist-head .t { font-weight: bold; }
    .hist-body { flex: 1; min-height: 0; display: flex; gap: 12px; }
    #histlist { flex: none; width: 270px; border: 1px solid #eee; border-radius: 4px; }
    .hist-pane { flex: 1; min-width: 0; min-height: 0; display: flex; flex-direction: column; gap: 6px; }
    #histinfo { font-size: 13px; color: #555; }
    #histview { flex: 1; min-height: 0; overflow-y: auto; border: 1px solid #eee; border-radius: 4px; padding: 14px 20px; line-height: 1.8; }
    #histview h1, #histview h2, #histview h3 { line-height: 1.3; }
    #histview blockquote { margin: 0; padding-left: 12px; border-left: 4px solid #ccc; color: #555; }
    #histview pre, #histview code { background: #f4f4f4; font-family: monospace; }
    #histview a { color: var(--m-ac-tx,#1a5fd1); text-decoration: underline; cursor: default; }
    .hist-tabs { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; }
    .hist-tabs button.tab { font: inherit; font-size: 13px; padding: 3px 12px; border: 1px solid #bbb; border-radius: 14px; background: #fafafa; cursor: pointer; }
    .hist-tabs button.tab.on { background: var(--m-ac,#2f6fed); color: #fff; border-color: var(--m-ac,#2f6fed); }
    .hist-tabs select { font: inherit; font-size: 13px; padding: 2px 6px; }
    #histdiff { flex: 1; min-height: 0; overflow: auto; border: 1px solid #eee; border-radius: 4px; padding: 8px 0; font-size: 14px; }
    #diffsum { font-size: 13px; color: #555; padding: 2px 14px 8px; }
    .dl { position: relative; padding: 2px 12px 2px 34px; line-height: 1.6; white-space: pre-wrap; word-break: break-word; border-left: 3px solid transparent; color: #666; }
    .dl::before { position: absolute; left: 12px; width: 14px; text-align: center; font-weight: bold; }
    .dl.add { background: #e8f7ec; border-left-color: #2e9d4f; color: #1d1d1d; }
    .dl.add::before { content: '+'; color: #2e9d4f; }
    .dl.del { background: #fdecec; border-left-color: #d64545; color: #1d1d1d; }
    .dl.del::before { content: '−'; color: #d64545; }
    .dl.add .chg { background: #a8e6b8; border-radius: 2px; }
    .dl.del .chg { background: #f6b5b5; border-radius: 2px; }
    .dl.skip { text-align: center; color: #999; font-size: 12px; padding: 4px; }
    .hist-actions { display: flex; gap: 8px; justify-content: flex-end; }
    .hist-box button.act { font: inherit; font-size: 14px; padding: 5px 12px; border: 1px solid #bbb; border-radius: 4px; background: #fafafa; cursor: pointer; }
    .hist-box button.act.primary { background: var(--m-ac,#2f6fed); color: #fff; border-color: var(--m-ac,#2f6fed); }
    .hist-box button.act:disabled { opacity: .45; cursor: default; }
    .doc .cur-tag { font-size: 10px; background: var(--m-ac,#2f6fed); color: #fff; border-radius: 8px; padding: 0 6px; margin-left: 6px; font-weight: normal; vertical-align: 1px; }

    /* リンク操作ポップオーバー */
    #linkpop { position: fixed; z-index: 30; display: flex; align-items: center; gap: 8px; max-width: 92vw; background: #2f3640; color: #fff; padding: 6px 8px; border-radius: 6px; font-size: 13px; box-shadow: 0 2px 8px rgba(0,0,0,.25); }
    #linkpop #poplabel { max-width: 260px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    #linkpop button { font: inherit; font-size: 12px; background: #fff; color: #222; border: 0; border-radius: 4px; padding: 3px 8px; cursor: pointer; }
    #linkpop button:disabled { opacity: .5; cursor: default; }

    /* ページリンク選択ダイアログ */
    #picker { position: fixed; inset: 0; z-index: 40; background: rgba(0,0,0,.35); display: flex; align-items: center; justify-content: center; padding: 16px; }
    .picker-box { background: #fff; width: 420px; max-width: 100%; max-height: 80vh; border-radius: 8px; display: flex; flex-direction: column; padding: 14px; gap: 10px; }
    .picker-title { font-weight: bold; }
    .picker-box input { font: inherit; font-size: 14px; padding: 6px 9px; border: 1px solid #bbb; border-radius: 4px; }
    #picklist { border: 1px solid #eee; border-radius: 4px; min-height: 80px; }
    .picker-foot { display: flex; justify-content: flex-end; gap: 8px; }
    .picker-foot button { font: inherit; padding: 5px 14px; border: 1px solid #bbb; border-radius: 4px; background: #fafafa; cursor: pointer; }
    .picker-foot button.primary { background: var(--m-ac,#2f6fed); border-color: var(--m-ac,#2f6fed); color: #fff; }
    .picker-foot button:disabled { opacity: .45; cursor: default; }
    .pk-label { display: flex; flex-direction: column; gap: 4px; font-size: 12px; color: #555; }
    #picklist { overflow-y: auto; }
    #picklist button.doc.sel { background: var(--m-ac-bd,#dbe7ff); outline: 2px solid var(--m-ac,#2f6fed); outline-offset: -2px; }

    @media (max-width: 720px) {
      .hist-body { flex-direction: column; }
      #histlist { width: auto; max-height: 28%; flex: none; }
      #sidebar { position: absolute; z-index: 20; top: 0; bottom: 0; left: 0; box-shadow: 2px 0 10px rgba(0,0,0,.2); }
      #editor { margin: 10px; padding: 16px; }

      /* ヘッダーは1行に */
      /* ツールバーは、1行にして横にスライドする。画面の上に固定するのは、この1〜2行だけ */
      .toolbars { display: contents; }
      .bar { position: sticky; z-index: 5; flex-wrap: nowrap; gap: 4px; align-items: center;
        height: 46px; box-sizing: border-box; padding: 6px 8px;
        overflow-x: auto; overflow-y: hidden; -webkit-overflow-scrolling: touch; overscroll-behavior-x: contain;
        scrollbar-width: none;
        /* 左右に続きがあるときだけ、端に影を出す */
        background:
          linear-gradient(to right, #fff 30%, rgba(255,255,255,0)) 0 0 / 36px 100% no-repeat local,
          linear-gradient(to left, #fff 30%, rgba(255,255,255,0)) 100% 0 / 36px 100% no-repeat local,
          radial-gradient(farthest-side at 0 50%, rgba(0,0,0,.22), rgba(0,0,0,0)) 0 0 / 12px 100% no-repeat scroll,
          radial-gradient(farthest-side at 100% 50%, rgba(0,0,0,.22), rgba(0,0,0,0)) 100% 0 / 12px 100% no-repeat scroll,
          #fff; }
      .bar::-webkit-scrollbar { display: none; }
      .bar > * { flex: 0 0 auto; }
      #tabbar { gap: 6px; }
      .tabpanel { flex-wrap: nowrap; }
      .bar .tabs button.tab { padding: 6px 10px; }
      .bar button { padding: 6px 11px; white-space: nowrap; }
      .bar .sep { margin: 0 2px; }
      #editor { padding: 18px 16px 80px; }
      #editor > h1:first-child { padding-right: 110px; font-size: 1.5em; margin-bottom: var(--tm-gap, 38px); }
      .titlemeta { max-width: calc(100% - 32px); }
      .crumbs.crumbs-top { padding: 10px 16px 0; }
      #actbar { top: 0; }
      #tabbar { top: 46px; }
      .crumbs { flex-wrap: nowrap; overflow-x: auto; white-space: nowrap; padding: 4px 10px; scrollbar-width: none; }
      .crumbs::-webkit-scrollbar { display: none; }
      .crumbs > * { flex: 0 0 auto; }
    }
    /* 印刷／PDF出力：画面の部品を隠し、本文だけをA4に流す */
    #printhead { display: none; }
    /* サイドバーの上部：絞り込み＋⋯メニュー（Feedのツリーと同じ見た目） */
    .side-head { position: relative; display: flex; align-items: center; gap: 6px; }
    body.show-recent #recentBtn { background: var(--m-ac-bg,#e3ecff); font-weight: 700; }
    #recentview { display: none; max-width: 860px; margin: 0 auto; padding: 28px 18px 80px; }
    body.show-recent #recentview { display: block; }
    body.show-recent #editor, body.show-recent .toolbars, body.show-recent #crumbs { display: none !important; }
    #recentview .rv-head { display: flex; flex-wrap: wrap; align-items: center; gap: 10px 16px; margin-bottom: 12px; font-size: 13px; color: #445; }
    #recentview .rv-head h2 { margin: 0 12px 0 0; font-size: 15px; color: #4a525b; }
    #recentview select, #recentview .rv-head button { border: 1px solid #d9dce0; border-radius: 99px; background: #fff; color: #4a525b; padding: 3px 12px; cursor: pointer; }
    /* 最近の更新の一覧：Metisa のトップと同じ、白いカードに1行ずつ（時刻は右端） */
    #rvList.metisa-rv { background: #fff; border: 1px solid #e6e7e9; border-radius: 10px; overflow: hidden; }
    #rvList .metisa-rv-day { margin: 0; padding: 6px 14px; background: #f6f7f8; border-bottom: 1px solid #eeeff1; font-size: 12px; color: #707780; }
    #rvList .metisa-rv-row { flex-wrap: wrap; align-items: baseline; gap: 2px 10px; padding: 10px 14px; border-bottom: 1px solid #eeeff1; border-radius: 0; }
    #rvList .metisa-rv-row:last-child { border-bottom: 0; }
    #rvList .metisa-rv-main { order: 1; flex: 1 1 0; min-width: 0; }
    #rvList .metisa-rv-title { font-weight: 600; color: #17191c; word-break: normal; overflow-wrap: anywhere; }
    #rvList .metisa-rv-row .badge { order: 2; margin-left: 0; }
    #rvList .metisa-rv-time { order: 3; width: auto; font-size: 12px; color: #707780; white-space: nowrap; }
    @media (max-width: 600px) {
      #recentview { padding: 18px 12px 60px; }
      #rvList .metisa-rv-main { flex: 1 1 100%; }
      #rvList .metisa-rv-row .badge { order: 3; }
      #rvList .metisa-rv-time { order: 4; }
    }
    #recentview select, #recentview .rv-head button { font: inherit; font-size: 13px; padding: 3px 6px; }
    #recentview .rv-count { color: #667; }
    label.pdfmeta { font-size: 13px; color: #445; display: inline-flex; align-items: center; gap: 3px; cursor: pointer; white-space: nowrap; }
    @media print {
      #printhead.empty { display: none !important; }
      #imgbar, #imghandle, #lightbox, #recentview, .papyru-board .pc-ctl, .papyru-tkproj .pc-ctl, .papyru-map .pc-ctl, .papyru-video .pc-ctl, .pcm-bar, .pcv-bar, .pc-bsel { display: none !important; }
      .papyru-video { break-inside: avoid; }
      .pcv-box { display: none !important; }
      .pcv-print { display: block !important; font-size: 13px; word-break: break-all; color: #333; }
      /* ボード：1ページに収まる大きさに縮めて、図全体を出す（縦長でも、次のページへ押し出されて空白になったり、見切れたりしない） */
      .papyru-board { break-inside: avoid; }
      .pcb-out, .pcb-out.zoomed { max-height: none !important; overflow: visible !important; text-align: center !important; }
      .pcb-out svg, .pcb-out.zoomed svg { width: auto !important; height: auto !important; max-width: 100% !important; max-height: 205mm !important; margin: 0 auto !important; }
      @page { size: A4; margin: 16mm 14mm; }
      html, body { height: auto !important; overflow: visible !important; background: #fff !important; }
      header, #sidebar, .toolbars, .pagetools, .titlemeta, #appmenu, #appmenu-backdrop, #linkpop, #status, #crumbs, #docmeta, dialog, .modal, #picker, #histview { display: none !important; }
      .layout, main { display: block !important; height: auto !important; overflow: visible !important; position: static !important; }
      #printhead { display: block; margin: 0 0 14px; padding-bottom: 8px; border-bottom: 2px solid #333; }
      #printhead h1 { font-size: 22pt; margin: 0 0 4px; }
      #printhead .pm { font-size: 9pt; color: #555; white-space: pre-line; line-height: 1.6; }
      #editor { max-width: none !important; margin: 0 !important; padding: 0 !important; border: none !important; border-radius: 0 !important;
        min-height: 0 !important; box-shadow: none !important; line-height: 1.7; font-size: 11pt; }
      #editor h1, #editor h2, #editor h3 { break-after: avoid; }
      .pcdb-wrap { max-height: none !important; overflow: visible !important; }
      .pcm-map { max-width: 100% !important; -webkit-print-color-adjust: exact; print-color-adjust: exact; }
      .pcm-map .leaflet-control-zoom { display: none !important; }
      .papyru-map.has-snap .pcm-map { display: none !important; }
      .papyru-map.has-snap .pcm-snap { display: block !important; margin: 0 auto; }
      /* 「ウィジェット枠なし」：枠・背景・見出し・操作類を無くして、本文に馴染ませる */
      body.print-plain .papyru-children, body.print-plain .papyru-children-all, body.print-plain .papyru-toc, body.print-plain .papyru-toc-1, body.print-plain .papyru-toc-2,
      body.print-plain .papyru-search, body.print-plain .papyru-db, body.print-plain .papyru-board, body.print-plain .papyru-tkproj, body.print-plain .papyru-map, body.print-plain .papyru-video {
        border: 0 !important; background: transparent !important; padding: 0 !important; border-radius: 0 !important; margin: 10px 0 !important; }
      body.print-plain .pc-head, body.print-plain .pcdb-foot, body.print-plain .pc-sqlview { display: none !important; }
      body.print-plain .pcb-out, body.print-plain .pcm-map, body.print-plain .pcdb-wrap { border: 0 !important; background: transparent !important; border-radius: 0 !important; }
      #editor > h1:first-child { padding-right: 0 !important; margin-bottom: .4em !important; }
      #editor table, #editor pre, #editor blockquote, #editor img, #editor tr { break-inside: avoid; }
      #editor img { max-width: 100% !important; }
      /* 地図のタイル画像・ピンは、幅を親に合わせる上の指定の対象から外す（対象にすると、タイルの幅が0になって灰色になる） */
      #editor .pcm-map img { max-width: none !important; }
      #editor a { color: var(--m-ac-tx,#1a4fb8); }
      * { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
    }
  </style>
  </head>
  <body>


  <div class="layout">
    <aside id="sidebar">
      <div class="side-head">
        <input id="filter" type="search" placeholder="タイトル・#タグ">
        <input type="file" id="mdFile" accept=".md,.markdown,.mdown,.txt,text/markdown,text/plain" multiple hidden>
      </div>
      <ul id="doclist"></ul>
    </aside>

    <main id="main">
      <div id="printhead"><h1 id="printTitle"></h1><div class="pm" id="printMeta"></div></div>
      <div class="toolbars">
        <div class="bar edit-only" id="actbar">
          <button id="save" class="primary edit-only" title="保存（Ctrl+S）">保存</button>
          <button id="saveView" class="edit-only" title="保存して、閲覧モードに戻る">保存終了</button>
          <button id="cancelEdit" class="edit-only" title="変更を破棄して、閲覧モードに戻る">破棄</button>
          <div id="fmtbar" class="fmtgroup edit-only">
            <span class="sep"></span>
          <button data-cmd="undo" title="元に戻す">↶</button>
          <button data-cmd="redo" title="やり直し">↷</button>
          <span class="sep"></span>
          <select id="blockSel" title="段落のスタイル（カーソルのある段落に適用）" aria-label="段落のスタイル">
            <option value="p">本文</option>
            <option value="h1">見出し1（大）</option>
            <option value="h2">見出し2（中）</option>
            <option value="h3">見出し3（小）</option>
            <option value="blockquote">引用</option>
            <option value="code">コード</option>
          </select>
          <span class="sep"></span>
          <button data-cmd="bold" title="太字"><b>B</b></button>
          <button data-cmd="italic" title="斜体"><i>I</i></button>
          <button data-cmd="underline" title="下線"><u>U</u></button>
          <button data-cmd="strikeThrough" title="打ち消し線"><s>S</s></button>
          </div>
        </div>
        <div class="bar edit-only" id="tabbar">
          <div class="tabs" role="tablist" aria-label="ツールバーの切り替え">
            <button class="tab" role="tab" data-tab="fmt" id="tabbtn-fmt" aria-controls="tab-fmt">書式</button>
            <button class="tab" role="tab" data-tab="ins" id="tabbtn-ins" aria-controls="tab-ins">挿入</button>
            <button class="tab" role="tab" data-tab="tbl" id="tabbtn-tbl" aria-controls="tab-tbl">表</button>
            <button class="tab" role="tab" data-tab="part" id="tabbtn-part" aria-controls="tab-part">ウィジェット</button>
          </div>
          <div class="tabpanel" role="tabpanel" id="tab-fmt" aria-labelledby="tabbtn-fmt">
            <button data-cmd="insertUnorderedList">• リスト</button>
            <button data-cmd="insertOrderedList">1. リスト</button>
            <span class="sep"></span>
            <button id="outdentBtn" title="字下げを減らす（Shift+Tab）">⇤ 戻す</button>
            <button id="indentBtn" title="字下げを増やす（Tab）">⇥ 字下げ</button>
            <span class="sep"></span>
            <button data-cmd="insertHorizontalRule">罫線</button>
            <button data-cmd="removeFormat">書式クリア</button>
          </div>
          <div class="tabpanel" role="tabpanel" id="tab-ins" aria-labelledby="tabbtn-ins" hidden>
            <button id="pagelink" title="保存済みのページへのリンクを作る（文字を選んでいればその文字に、無ければページタイトルでリンク）">ページリンク</button>
            <button id="urlLinkBtn" title="選択した文字を、URLへのリンクにする（Ctrl+K）">URLリンク</button>
            <button id="ticketBtn" title="チケットを検索して、タイトルとステータスを表示するリンクを挿入">チケット</button>
            <button id="wikipediaBtn" title="キーワードを入力して、Wikipediaへのリンク「キーワード(wikipedia)」を挿入（文字を選択していればそれがキーワード）">Wikipedia</button>
            <button id="unlinkBtn" title="選択範囲（またはカーソル位置）のリンクを解除">リンク解除</button>
            <span class="sep"></span>
            <button id="imgBtn" title="画像をアップロードして埋め込む（貼り付け・ドラッグでも可）">画像</button>
            <input type="file" id="imgFile" accept="image/png,image/jpeg,image/gif,image/webp" multiple hidden>
          </div>
          <div class="tabpanel" role="tabpanel" id="tab-tbl" aria-labelledby="tabbtn-tbl" hidden>
            <button id="tblInsert" title="カーソル位置に3行×3列の表を挿入">表</button>
            <span class="sep"></span>
            <button data-tbl="rowAdd" title="カーソルのある行の下に行を追加">行＋</button>
            <button data-tbl="rowDel" title="カーソルのある行を削除">行－</button>
            <button data-tbl="colAdd" title="カーソルのある列の右に列を追加">列＋</button>
            <button data-tbl="colDel" title="カーソルのある列を削除">列－</button>
            <button data-tbl="tblDel" title="カーソルのある表を削除">表削除</button>
          </div>
          <div class="tabpanel" role="tabpanel" id="tab-part" aria-labelledby="tabbtn-part" hidden>
            <button id="tocBtn" title="このページの見出しから目次を作り、カーソルのある段落の下に埋め込む">目次</button>
            <button id="searchBtn" title="キーワードをタイトルに含むページの一覧を、カーソルのある段落の下に埋め込む">キーワード一覧</button>
            <button id="childrenBtn" title="このページの子ページ一覧を、カーソルのある段落の下に埋め込む">子ページ一覧</button>
            <button id="boardBtn" title="ホワイトボードアプリのボードを、カーソルのある段落の下に図として埋め込む（表示専用）">ホワイトボード</button>
            <button id="tkBtn" title="チケット管理のプロジェクトを、一覧・ボード・タイムラインに切り替えられる形で、カーソルのある段落の下に埋め込む">チケット</button>
            <button id="mapBtn" title="地図（OpenStreetMap）を、カーソルのある段落の下に埋め込む。場所名で検索して、ピンを置ける">地図</button>
            <button id="videoBtn" title="動画（YouTube・Vimeo・ニコニコ動画・mp4）を、カーソルのある段落の下に埋め込む。URLを貼るだけ">動画</button>
            <button id="dbBtn" title="dbアプリのテーブルを、登録済みのクエリ（SELECT 文）で絞り込んで表として、カーソルのある段落の下に埋め込む">DB表</button>
          </div>
        </div>

        <div id="docmeta" class="crumbs meta collapsed"><span id="metatext" hidden></span><span id="status"></span></div>
      </div>

      <section id="recentview" aria-label="最近の更新">
        <div class="rv-head"><h2>最近の更新</h2>
          <label>期間 <select id="rvRange"><option value="1">今日</option><option value="7" selected>7日間</option><option value="30">30日間</option><option value="0">すべて</option></select></label>
          <label>ステータス <select id="rvStatus"><option value="">すべて</option><option value="none">なし</option><option value="draft">Draft</option><option value="review">In review</option><option value="approved">Approved</option></select></label>
          <button id="rvReload" type="button" title="一覧を読み込み直す">更新</button><span id="rvCount" class="rv-count"></span>
        </div>
        <div id="rvList"></div>
      </section>
      <div id="crumbs" class="crumbs crumbs-top" hidden></div>
      <div id="pagetools" class="pagetools" hidden>
        <button id="editBtn" class="primary view-only" title="このページを編集する">編集</button>
        <button id="pageMenuBtn" class="pt-menu" type="button" title="ページメニュー" aria-label="ページメニュー" aria-haspopup="menu" aria-expanded="false">⋯</button>
        <div id="pageMenu" class="pagemenu" role="menu" aria-label="ページメニュー" hidden>
          <div class="pm-slot"><span id="metisa-watch-slot"></span></div>
          <button id="addchild" class="pm-item view-only" role="menuitem" title="開いているページの下に、新しい子ページを作る">子ページを作成</button>
          <button id="moveBtn" class="pm-item view-only" role="menuitem" title="開いているページの親ページを変更する">親を変更</button>
          <button id="histBtn" class="pm-item view-only" role="menuitem" title="このページの更新履歴を見る">履歴</button>
          <button id="blBtn" class="pm-item" role="menuitem" title="このページを参照しているページ・チケットの一覧">被リンク</button>
          <button id="mdExportBtn" class="pm-item view-only" role="menuitem" title="このページをMarkdown（.md）ファイルとして書き出す">MD出力</button>
          <button id="pdfBtn" class="pm-item view-only" role="menuitem" title="このページをPDFとして保存／印刷する（印刷ダイアログで「PDFに保存」を選びます）">PDF出力</button>
          <label id="pdfMetaWrap" class="view-only pdfmeta pm-sub" title="PDFの先頭に、最終更新・ID・ステータス・出力日時を入れるかどうか"><input type="checkbox" id="pdfMeta" checked>メタ情報付き</label>
          <label id="pdfPlainWrap" class="view-only pdfmeta pm-sub" title="PDFで、ウィジェット（ボード・地図・DB表・子ページ一覧・目次など）の枠・背景色・見出しを無くして、本文に馴染ませます"><input type="checkbox" id="pdfPlain">ウィジェット枠なし</label>
          <button id="copyLink" class="pm-item" role="menuitem" title="このページ固有のリンク（パーマリンク）をコピー">🔗 リンクをコピー</button>
          <button id="delBtn" class="pm-item danger view-only" role="menuitem" title="開いているページを削除する">削除</button>
          <div class="pm-info"><span id="pmRev">履歴 －件</span><span id="pmId"></span></div>
        </div>
      </div>
      <div id="pageicon" class="pageicon" hidden aria-hidden="true"></div>
      <div id="titlemeta" class="titlemeta" hidden>
        <button type="button" id="emojiBtn" class="tm-emoji" title="このページの絵文字アイコンを設定する" aria-label="絵文字アイコン" aria-haspopup="dialog">☺</button>
        <select id="docStatus" title="このページのステータス（変更するとすぐ反映されます）" aria-label="ステータス"><option value="">ステータス無し</option><option value="draft">Draft</option><option value="review">In review</option><option value="approved">Approved</option></select>
        <span id="updText" class="tm-upd" title="最終更新日時"></span>
        <span id="updBy" class="tm-av" hidden></span>
        <span id="tagList" style="display:contents"></span>
        <button type="button" id="tagAdd" class="tm-tagadd" title="このページにタグを付ける（複数可）">＋ タグ</button>
        <input type="text" id="tagInput" class="tm-taginput" list="tagSuggest" maxlength="30" placeholder="タグ名 Enterで追加" aria-label="タグ名" hidden>
        <datalist id="tagSuggest"></datalist>
      </div>
      <div id="editor" spellcheck="false"><h1><br></h1></div>
    </main>
  </div>

  <div id="emojiPop" class="emoji-pop" role="dialog" aria-label="絵文字アイコンを選ぶ" hidden>
    <div id="emojiGrid" class="emoji-grid"></div>
    <div class="emoji-row">
      <input type="text" id="emojiInput" maxlength="16" placeholder="絵文字を入力・貼り付け" aria-label="絵文字を入力" autocomplete="off">
      <button type="button" id="emojiSet">決定</button>
      <button type="button" id="emojiClear">外す</button>
    </div>
  </div>

  <div id="linkpop" hidden>
    <span id="poplabel"></span>
    <button id="popopen">開く</button>
    <button id="popnew" title="新しいタブで開く（Ctrl/Cmd+クリックでも同じ）">新しいタブ</button>
    <button id="popedit" hidden>編集</button>
    <button id="popremove">解除</button>
  </div>

  <div id="histdlg" hidden>
    <div class="hist-box" role="dialog" aria-label="更新履歴">
      <div class="hist-head">
        <span class="t" id="histtitle">更新履歴</span>
        <button class="act" id="histclose">閉じる</button>
      </div>
      <div class="hist-body">
        <ul id="histlist"></ul>
        <div class="hist-pane">
          <div id="histinfo"></div>
          <div class="hist-tabs">
            <button class="tab on" id="tabView">内容</button>
            <button class="tab" id="tabDiff">差分</button>
            <select id="diffbase" aria-label="比較対象" hidden>
              <option value="prev">1つ前の版 → この版</option>
              <option value="latest">この版 → 現在の版</option>
            </select>
          </div>
          <div id="histview"></div>
          <div id="histdiff" hidden></div>
          <div class="hist-actions">
            <button class="act primary" id="histrestore" disabled>この版を編集用に読み込む</button>
          </div>
        </div>
      </div>
    </div>
  </div>

  <div id="picker" hidden>
    <div class="picker-box" role="dialog" aria-label="リンク先のページを選択">
      <div class="picker-title" id="pickertitle">リンク先のページを選択</div>
      <label id="linktextrow" class="pk-label">リンクの文字
        <input id="linktext" type="text" placeholder="空白のときは、選んだページのタイトルを使います" autocomplete="off">
      </label>
      <input id="pickfilter" type="search" placeholder="リンク先ページをタイトルで絞り込み" aria-label="リンク先ページを絞り込み">
      <ul id="picklist"></ul>
      <div class="picker-foot">
        <button id="pickcancel">キャンセル</button>
        <button id="pickok" class="primary" disabled>OK</button>
      </div>
    </div>
  </div>

  <script>
  (() => {
    const $ = id => document.getElementById(id);
    const ep = {{SCRIPT_JS}};          // index.cgi のパス（API の送信先）
    const BOARD_BASE = {{BOARD_JS}};     // ホワイトボードの場所（既定 /board/）
    const TICKET_BASE = {{TICKET_JS}};   // チケット管理の場所（既定 /ticket/）
    const DB_BASE = {{DB_JS}};           // dbアプリの場所（既定 /db/）
    const LEAFLET_BASE = {{LEAFLET_JS}}; // 地図ライブラリ Leaflet の置き場所（既定 /shared/leaflet/）
    const PERMA_BASE = {{PERMA_JS}};   // パーマリンクの土台URL（空なら ?id= 形式）
    const INITIAL_ID = {{ID_JS}};      // URL で指定されたページID
    // 最初に開くページの内容。CGIが、ページ表示のHTMLに埋め込んでいる（DB表の結果も含む）。取得のリクエストは不要
    let INITIAL_DOC = JSON.parse({{DOC_JS}});
    const NAME_RE = /^[A-Za-z0-9_-]{1,50}$/;
    const HOME_ID = 'top';             // 「top」は専用の最近の更新画面（ページではない）。旧名の「home」も同じ扱い
    const RESERVED_IDS = ['top', 'home'];
    const editor = $('editor');
    const main = $('main');
    const statusEl = $('status');
    const listEl = $('doclist');
    const filterEl = $('filter');
    const pop = $('linkpop');
    const picker = $('picker');
    const pickFilter = $('pickfilter');
    const pickList = $('picklist');

    let currentId = '';   // 開いている文書のID（空なら未保存の新規文書）
    let dirty = false;    // 未保存の変更があるか
    MetisaUI.guardUnload(() => dirty);   // ページを閉じる・更新するときの警告（共通 lib/ui.rb）
    let saving = false;
    let docs = [];        // 保存済み文書の一覧キャッシュ [{id, title, parent, updated}]
    let savedRange = null;
    let editingAnchor = null; // 「編集」で開いたとき、書き換える対象のリンク
    let savedText = '';       // ページリンク作成時に選択していた文字
    let pickedId = '';        // ダイアログで選んだリンク先ページ
    let popAnchor = null;
    let currentEmoji = '';    // 開いている文書の絵文字アイコン（'' = 無し）
    let currentStatus = '';   // 開いている文書のステータス（'' / draft / review / approved）
    let currentTags = [];     // 開いている文書のタグ（複数）
    let currentParent = '';   // 開いている文書（新規なら作成予定）の親ID。空なら最上位
    let pickerMode = 'link';  // 'link' = ページリンクの選択 / 'parent' = 親ページの選択
    let mode = 'edit';        // 'view' = 閲覧モード（読み取り専用） / 'edit' = 編集モード
    let docMeta = null;       // 開いている文書の {updated, revisions}

    // サイドバーで折りたたんでいる文書のID（この端末のブラウザにだけ記憶する）
    const COLLAPSE_KEY = 'papyru_collapsed';
    let collapsed = new Set();
    try { collapsed = new Set(JSON.parse(localStorage.getItem(COLLAPSE_KEY) || '[]')); } catch (_) {}
    const saveCollapsed = () => {
      try { localStorage.setItem(COLLAPSE_KEY, JSON.stringify([...collapsed])); } catch (_) {}
    };

    // スマホでは、メッセージを画面下に一時表示する（PCでは、ツールバーの右端に出しっぱなし）
    const msg = MetisaUI.statusMsg(statusEl, { onShow: () => syncMetaBar() });   // 共通（lib/ui.rb）


    // ---------- 親子ツリー ----------

    let byId = new Map();   // id -> 文書
    let kids = new Map();   // 親ID（最上位は ''）-> 子の配列（タイトル順）
    const byTitle = (a, b) => a.title.localeCompare(b.title, 'ja', { numeric: true });
    // ツリーの並び順（タイトル順／更新日順）。選んだ順は、この端末に覚えておく
    // サイドバー上部の「絞り込み（✕）＋⋯メニュー」は、全アプリ共通の部品（lib/ui.rb の MetisaUI.sideTools）
    const sideTools = MetisaUI.sideTools({
      input: filterEl, menuTitle: 'メニュー（最近の更新・並び順・Markdown）',
      sort: { key: 'papyru_sort', def: 'title', modes: [['updated', '更新日順', '更新が新しいページを上に'], ['title', 'タイトル順', 'タイトルの五十音・ABC順']] },
      onSort: () => { indexDocs(); renderList(); },
      items: [
        { id: 'recentBtn', label: '🕘 最近の更新', title: '最近の更新を表示', run: () => showRecent() },
        'sep', 'sort', 'sep',
        { id: 'mdImportBtn', label: '📥 MD取り込み', title: 'Markdown（.md）ファイルを、新しいページとして取り込む（複数選択できます）', run: () => $('mdFile').click() },
        { id: 'mdExportAllBtn', label: '📤 全ページ書き出し', title: 'すべてのページを、親子の階層をフォルダにしたMarkdown（zip）で書き出す', run: () => exportAllMd() }
      ]
    });
    const byUpdated = (a, b) => String(b.updated || '').localeCompare(String(a.updated || '')) || byTitle(a, b);
    const treeCmp = () => (sideTools.getSort() === 'updated' ? byUpdated : byTitle);
    const titleOf = id => (byId.get(id) || {}).title;

    function indexDocs() {
      byId = new Map(docs.map(d => [d.id, d]));
      for (const d of docs) {
        d.parent = (d.parent && d.parent !== d.id && byId.has(d.parent)) ? d.parent : '';
      }
      // 親をたどっても最上位に着かない（循環）場合は、一覧から消えないよう最上位に戻す
      for (const d of docs) {
        let c = d.parent, n = 0;
        while (c && n++ <= docs.length) c = byId.get(c).parent;
        if (c) d.parent = '';
      }
      kids = new Map();
      for (const d of docs) {
        if (!kids.has(d.parent)) kids.set(d.parent, []);
        kids.get(d.parent).push(d);
      }
      for (const arr of kids.values()) arr.sort(treeCmp());
    }

    // 最上位から親までの文書の配列（自分自身は含まない）
    function ancestorsOf(id) {
      const out = [];
      let c = (byId.get(id) || {}).parent;
      while (c && out.length < 100) {
        const d = byId.get(c);
        if (!d) break;
        out.unshift(d);
        c = d.parent;
      }
      return out;
    }

    function descendantIds(id) {
      const set = new Set();
      const stack = [id];
      while (stack.length) {
        for (const k of kids.get(stack.pop()) || []) {
          if (!set.has(k.id)) { set.add(k.id); stack.push(k.id); }
        }
      }
      return set;
    }

    const pathText = id => ancestorsOf(id).map(d => d.title).join(' › ');

    // ---------- 通信ヘルパー ----------

    // サーバーがJSON以外（エラーページ等）を返した場合に、原因が分かる内容を表示する
    function readJson(r) { return window.MetisaUI.readJson(r); }   // 共通（lib/ui.rb）

    // UTF-8 の文字列を base64 に変換
    function toBase64(str) {
      const bytes = new TextEncoder().encode(str);
      let bin = '';
      for (let i = 0; i < bytes.length; i += 0x8000) {
        bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
      }
      return btoa(bin);
    }

    // ---------- ページリンク ----------

    // ページリンクは href="#doc=<文書ID>" の形で保存する
    function docIdOf(a) {
      const h = a.getAttribute('href') || '';
      const base = location.origin + location.pathname;
      const frag = h.startsWith('#doc=') ? h : (h.startsWith(base + '#doc=') ? h.slice(base.length) : '');
      const m = frag.match(/^#doc=([A-Za-z0-9_-]+)$/);
      if (m) return m[1];
      return a.dataset && /^[A-Za-z0-9_-]+$/.test(a.dataset.doc || '') ? a.dataset.doc : null;   // 閲覧モードで実URLに差し替えたリンク
    }

    // 閲覧モードでは、リンクを「ふつうのリンク」にする。
    //  ・ページリンクは実際のURL（?id=…）を持たせる → ブラウザの機能（Ctrl/Cmd+クリック＝新しいタブ、Shift+クリック＝新しいウィンドウ、
    //    中ボタン、PCの右クリックメニュー、スマホの長押しメニュー）がそのまま使える
    //  ・外部URLは target=_blank にする
    // 編集モードに入るときは元の形（#doc=ID）に戻す。保存されるのは常に元の形。
    function decorateLinks() {
      try {
        editor.querySelectorAll('a').forEach(a => {
          if (a.classList.contains('pc-item')) return;
          const id = docIdOf(a);
          if (id) {
            a.dataset.doc = id;
            a.setAttribute('href', urlFor(id));
          } else {
            const href = a.getAttribute('href') || '';
            if ((/^https?:\/\//i.test(href) || /^\/(?!\/)/.test(href)) && !a.target) {
              a.target = '_blank'; a.rel = 'noopener'; a.dataset.dl = '1';
            }
          }
        });
      } catch (e) {}
    }
    function undecorateLinks(root) {
      (root || editor).querySelectorAll('a').forEach(a => {
        if (a.dataset.doc) { a.setAttribute('href', '#doc=' + a.dataset.doc); delete a.dataset.doc; }
        if (a.dataset.dl) { a.removeAttribute('target'); a.removeAttribute('rel'); delete a.dataset.dl; }
      });
    }
    // 新しいタブで開く（Ctrl/Cmd+クリック・ポップアップの「新しいタブ」用。編集モードでは今のページを離れない）
    function openLinkNewTab(a) {
      const id = docIdOf(a);
      if (id) { window.open(absUrl(id), '_blank', 'noopener'); return; }
      const href = a.getAttribute('href') || '';
      if (/^(https?:\/\/|mailto:)/i.test(href) || /^\/(?!\/)/.test(href)) window.open(href, '_blank', 'noopener');
    }

    // ---------- Wikipediaリンク：表示は「キーワード(wikipedia)」に統一 ----------
    const WIKI_RE = /^https?:\/\/([a-z-]+)\.(?:m\.)?wikipedia\.org\/wiki\/([^?#]+)/i;
    const WIKI_SUFFIX = '(wikipedia)';
    function wikiKeywordOf(a) {
      const m = WIKI_RE.exec(a.getAttribute('href') || '');
      if (!m) return null;
      try { return decodeURIComponent(m[2]).replace(/_/g, ' '); } catch (e) { return m[2].replace(/_/g, ' '); }
    }
    function normalizeWikipediaLinks(root) {
      root.querySelectorAll('a[href]').forEach(a => {
        const kw = wikiKeywordOf(a);
        if (!kw) return;
        const label = kw + WIKI_SUFFIX;
        if (a.textContent !== label) a.textContent = label;
      });
    }
    function insertWikipediaLink() {
      const sel = getSelection();
      const inEditor = sel.rangeCount && editor.contains(sel.anchorNode);
      const saved = inEditor ? sel.getRangeAt(0).cloneRange() : null;
      const def = inEditor ? sel.toString().trim() : '';
      const kw = (prompt('Wikipediaで調べるキーワード', def) || '').trim();
      if (!kw) { editor.focus(); return; }
      editor.focus();
      if (saved) { sel.removeAllRanges(); sel.addRange(saved); }
      const a = document.createElement('a');
      a.href = 'https://ja.wikipedia.org/wiki/' + encodeURIComponent(kw.replace(/ /g, '_'));
      a.textContent = kw + WIKI_SUFFIX;
      const r = getSelection().rangeCount ? getSelection().getRangeAt(0) : null;
      if (r && editor.contains(r.commonAncestorContainer)) {
        r.deleteContents();
        r.insertNode(a);
        r.setStartAfter(a); r.collapse(true);
        getSelection().removeAllRanges(); getSelection().addRange(r);
      } else {
        editor.appendChild(a);
      }
      editor.dispatchEvent(new Event('input'));
    }

    // ブラウザによってhrefが絶対URLに変換されることがあるため、保存前に #doc=ID に揃える
    function serializeEditor() {
      const clone = editor.cloneNode(true);
      // 画像は data-img だけ残す（アップロードされていない画像は保存しない）
      clone.querySelectorAll('img').forEach(i => {
        const n = i.dataset.img;
        if (!n) { i.remove(); return; }
        const c = document.createElement('img');
        c.setAttribute('data-img', n);
        if (+i.dataset.w >= 16) c.setAttribute('data-w', String(Math.round(+i.dataset.w)));
        if (/^(left|center|right)$/.test(i.dataset.al || '')) c.setAttribute('data-al', i.dataset.al);
        i.replaceWith(c);
      });
      // 子ページ一覧は、中身を捨てて目印の空 div だけを保存する
      clone.querySelectorAll(WIDGET_SEL).forEach(w => {
        const d = document.createElement('div');
        d.className = widgetClass(w);
        if (d.className === 'papyru-search') d.setAttribute('data-kw', w.dataset.kw || '');
        if (d.className === 'papyru-db') d.setAttribute('data-dbq', w.dataset.dbq || '');
        if (d.className === 'papyru-map') { ['lat', 'lng', 'z', 'mh', 'mk'].forEach(k => d.setAttribute('data-' + k, w.dataset[k] || '')); }
        if (d.className === 'papyru-video') { ['vp', 'vid', 'vt', 'va'].forEach(k => { if (w.dataset[k]) d.setAttribute('data-' + k, w.dataset[k]); }); }
        if (d.className === 'papyru-tkproj') { d.setAttribute('data-tp', w.dataset.tp || ''); d.setAttribute('data-tv', w.dataset.tv || 'list'); }
        if (d.className === 'papyru-board') { d.setAttribute('data-bid', w.dataset.bid || ''); if (+w.dataset.bz >= 10) d.setAttribute('data-bz', String(Math.round(+w.dataset.bz))); }
        w.replaceWith(d);
      });
      normalizeWikipediaLinks(clone);
      undecorateLinks(clone);
      clone.querySelectorAll('a').forEach(a => {
        const id = docIdOf(a);
        if (id) a.setAttribute('href', '#doc=' + id);
      });
      return clone.innerHTML;
    }

    function removeAnchor(a) {
      const parent = a.parentNode;
      while (a.firstChild) parent.insertBefore(a.firstChild, a);
      parent.removeChild(a);
      parent.normalize();
    }

    function anchorAtCaret() {
      const sel = window.getSelection();
      if (!sel.rangeCount || !sel.anchorNode || !editor.contains(sel.anchorNode)) return null;
      let n = sel.anchorNode;
      if (n.nodeType === 3) n = n.parentNode;
      const a = n.closest ? n.closest('a') : null;
      return a && editor.contains(a) ? a : null;
    }

    function openLink(a) {
      const id = docIdOf(a);
      if (id) {
        if (!titleOf(id)) return msg('リンク先のページが見つかりません', true);
        return load(id);
      }
      const href = a.getAttribute('href') || '';
      if (/^(https?:\/\/|mailto:)/i.test(href) || /^\/(?!\/)/.test(href)) window.open(href, '_blank', 'noopener');
    }

    // カーソルがリンク内にあるとき、「開く／解除」の小さなメニューを表示する
    function updatePop() {
      if (mode !== 'edit') { pop.hidden = true; popAnchor = null; return; }   // 閲覧モードでは出さない
      const a = anchorAtCaret();
      popAnchor = a;
      if (!a) { pop.hidden = true; return; }
      const id = docIdOf(a);
      const label = $('poplabel');
      const openBtn = $('popopen');
      $('popedit').hidden = !id;          // 編集できるのはページリンクだけ（URLリンクは Ctrl+K）
      if (id) {
        const t = titleOf(id);
        label.textContent = t ? `ページ：${t}` : 'リンク先のページが見つかりません';
        openBtn.disabled = !t; $('popnew').disabled = !t;
      } else {
        $('popnew').disabled = false;
        label.textContent = a.dataset.ticket ? `チケット：${a.dataset.ticket}` : (a.getAttribute('href') || '');
        openBtn.disabled = false;
      }
      pop.hidden = false;
      const rect = a.getBoundingClientRect();
      const left = Math.min(Math.max(8, rect.left), Math.max(8, window.innerWidth - pop.offsetWidth - 8));
      let top = rect.bottom + 6;
      if (top + pop.offsetHeight > window.innerHeight) top = Math.max(8, rect.top - pop.offsetHeight - 6);
      pop.style.left = left + 'px';
      pop.style.top = top + 'px';
    }

    function showPicker(mode, title) {
      pickerMode = mode;
      $('pickertitle').textContent = title;
      pickFilter.value = '';
      pickedId = '';
      $('linktextrow').hidden = mode !== 'link';      // 親ページの選択には、文字入力もOKボタンも要らない
      $('pickok').hidden = mode === 'parent';
      $('pickok').disabled = true;
      pickFilter.placeholder = mode === 'ticket' ? 'ID・タイトル・ラベル・担当者で検索' : 'リンク先ページをタイトルで絞り込み';
      renderPicker();
      picker.hidden = false;
      pickFilter.focus();
    }

    // ページリンク：文字を選んでいればその文字を、無ければ空欄を入れた状態でダイアログを開く
    function openPicker() {
      const sel = window.getSelection();
      const inEditor = sel.rangeCount && editor.contains(sel.anchorNode) && editor.contains(sel.focusNode);
      editingAnchor = null;
      savedRange = inEditor ? sel.getRangeAt(0).cloneRange() : null;
      savedText = inEditor && !sel.isCollapsed ? sel.toString().replace(/\s+/g, ' ').trim() : '';
      showPicker('link', 'リンクを作成');
      $('linktext').value = savedText;
    }

    // ---------- チケットリンク（チケット管理アプリのチケットを検索して、タイトルとステータスを表示） ----------
    const TICKET_STATUS = { todo: '未着手', doing: '進行中', review: 'レビュー', done: '完了' };
    const ticketApi = TICKET_BASE;   // 統合版では /ticket/ がそのままAPI（index.cgi を直接指すと配信が拒否される）
    let ticketList = [];            // 最後に取得したチケット一覧（summary）
    let ticketState = 'idle';       // idle / loading / ok / login / error
    let ticketAt = 0;
    async function fetchTickets(force) {
      if (!force && ticketState === 'ok' && Date.now() - ticketAt < 30000) return ticketList;
      ticketState = 'loading';
      try {
        const r = await fetch(ticketApi + '?action=list', { credentials: 'same-origin', cache: 'no-store' });
        if (r.status === 401) { ticketState = 'login'; throw new Error('login'); }
        const j = await r.json();
        if (!r.ok || j.ok === false) throw new Error(j.error || r.status);
        ticketList = Array.isArray(j.issues) ? j.issues : [];
        ticketState = 'ok'; ticketAt = Date.now();
        return ticketList;
      } catch (e) {
        if (ticketState === 'loading') ticketState = 'error';
        throw e;
      }
    }
    const ticketLabel = i => `${i.id} ${i.title}［${TICKET_STATUS[i.status] || i.status}］`;
    const ticketHref = id => ticketApi + '?id=' + encodeURIComponent(id);
    function fillTicketAnchor(a, i) {
      a.setAttribute('href', ticketHref(i.id));
      a.setAttribute('class', 'papyru-ticket');
      a.setAttribute('data-ticket', i.id);
      a.setAttribute('data-st', TICKET_STATUS[i.status] ? i.status : '');
      const t = ticketLabel(i);
      if (a.textContent !== t) a.textContent = t;
    }
    // 開いたページの中のチケットリンクを、チケット管理の最新の内容（タイトル・ステータス）に更新する。
    // チケット管理にログインしていない等で取得できなければ、保存済みの表示のままにする
    async function refreshTicketLinks(root) {
      if (!root.querySelector('a[data-ticket]')) return;
      try {
        const list = await fetchTickets(false);
        const map = new Map(list.map(i => [i.id, i]));
        const sel = window.getSelection();
        root.querySelectorAll('a[data-ticket]').forEach(a => {
          const i = map.get(a.getAttribute('data-ticket'));
          if (!i) return;
          if (sel.rangeCount && a.contains(sel.anchorNode)) return;    // 入力中のリンクは触らない
          fillTicketAnchor(a, i);
        });
      } catch (e) { /* 取得できなければ保存済みの表示のまま */ }
    }
    function openTicketPicker() {
      const sel = window.getSelection();
      const inEditor = sel.rangeCount && editor.contains(sel.anchorNode) && editor.contains(sel.focusNode);
      editingAnchor = null;
      savedRange = inEditor ? sel.getRangeAt(0).cloneRange() : null;
      showPicker('ticket', 'チケットを検索してリンクを挿入');
      fetchTickets(true).then(renderPicker, renderPicker);
    }
    function insertTicketLink(id) {
      const i = ticketList.find(x => x.id === id);
      if (!i) return;
      closePicker();
      editor.focus();
      const sel = window.getSelection();
      sel.removeAllRanges();
      if (savedRange && editor.contains(savedRange.commonAncestorContainer)) sel.addRange(savedRange);
      else { const r = document.createRange(); r.selectNodeContents(editor); r.collapse(false); sel.addRange(r); }
      const range = sel.getRangeAt(0);
      const a = document.createElement('a');
      fillTicketAnchor(a, i);
      range.deleteContents();
      range.insertNode(a);
      range.setStartAfter(a); range.collapse(true);
      sel.removeAllRanges(); sel.addRange(range);
      dirty = true;
      editor.dispatchEvent(new Event('input'));
      msg(`チケットリンクを付けました：${i.id}`);
    }
    function confirmPick(id) {
      if (pickerMode === 'ticket') insertTicketLink(id); else applyPageLink(id);
    }

    // 作成済みのページリンクを、同じダイアログで編集する（文字とリンク先を変えられる）
    function editPageLink(a) {
      const id = docIdOf(a);
      if (!a || !id) return;
      editingAnchor = a;
      savedRange = null;
      savedText = '';
      showPicker('link', 'ページリンクを編集');
      $('linktext').value = a.textContent;
      if (docs.some(d => d.id === id)) {
        applyChoice(id);
        const cur = pickList.querySelector('button.sel');
        if (cur) cur.scrollIntoView({ block: 'nearest' });
      }
      pop.hidden = true;
    }

    function openParentPicker() {
      showPicker('parent', '親ページを選択');
    }

    function closePicker() {
      picker.hidden = true;
      editingAnchor = null;
    }

    function renderTicketPicker(q) {
      pickList.replaceChildren();
      const note = (text, href) => {
        const li = document.createElement('li');
        li.className = 'empty';
        if (href) {
          li.append(text + ' ');
          const a = document.createElement('a');
          a.href = href; a.target = '_blank'; a.rel = 'noopener'; a.textContent = 'チケット管理を開く';
          li.append(a);
        } else li.textContent = text;
        pickList.append(li);
      };
      if (ticketState === 'loading' || ticketState === 'idle') return note('チケットを読み込み中…');
      if (ticketState === 'login') return note('チケット管理にログインしていません。ログインしてから、もう一度お試しください。', TICKET_BASE);
      if (ticketState === 'error') return note('チケットを取得できませんでした。', TICKET_BASE);
      const terms = q.split(/[\s\u3000]+/).filter(Boolean);
      const hay = i => `${i.id} ${i.title} ${(i.labels || []).join(' ')} ${i.assignee || ''} ${TICKET_STATUS[i.status] || ''}`.toLowerCase();
      const items = ticketList.filter(i => terms.every(t => hay(i).includes(t)))
        .sort((a, b) => a.project === b.project ? b.num - a.num : a.project < b.project ? -1 : 1);
      if (!items.length) return note(ticketList.length ? '該当するチケットがありません' : 'チケットがありません');
      for (const i of items.slice(0, 100)) {
        const li = document.createElement('li');
        const b = document.createElement('button');
        b.className = 'doc' + (i.id === pickedId ? ' sel' : '');
        b.dataset.id = i.id;
        b.innerHTML = '<span class="t"></span><span class="d"></span>';
        b.querySelector('.t').textContent = `${i.id}　${i.title}`;
        b.querySelector('.d').textContent = `${TICKET_STATUS[i.status] || i.status}${i.assignee ? ' ・ ' + i.assignee.split('@')[0] : ''}`;
        li.append(b);
        pickList.append(li);
      }
      if (items.length > 100) note(`ほか ${items.length - 100} 件（絞り込んでください）`);
    }

    function renderPicker() {
      const q = pickFilter.value.trim().toLowerCase();
      if (pickerMode === 'ticket') return renderTicketPicker(q);
      let items;
      if (pickerMode === 'parent') {
        // 自分自身と、自分の子孫は親にできない（循環してしまうため）
        const banned = currentId ? descendantIds(currentId) : new Set();
        if (currentId) banned.add(currentId);
        items = docs.filter(d => !banned.has(d.id) && d.title.toLowerCase().includes(q)).sort(byTitle);
      } else {
        items = docs.filter(d => d.title.toLowerCase().includes(q));
      }
      pickList.replaceChildren();
      const addRow = (id, title, sub, isTop) => {
        const li = document.createElement('li');
        const b = document.createElement('button');
        b.className = 'doc';
        b.dataset.id = id;
        if (isTop) b.dataset.top = '1';
        b.innerHTML = '<span class="t"></span><span class="d"></span>';
        b.querySelector('.t').textContent = title;
        b.querySelector('.d').textContent = sub;
        if (pickerMode === 'link' && id === pickedId) b.classList.add('sel');
        li.append(b);
        pickList.append(li);
      };
      if (pickerMode === 'parent' && !q) {
        addRow('', '（最上位にする）', currentParent ? '親ページなし' : '現在の位置', true);
      }
      if (!items.length) {
        const li = document.createElement('li');
        li.className = 'empty';
        li.textContent = docs.length ? '該当するページがありません' : '保存済みのページがありません（先に保存してください）';
        pickList.append(li);
        return;
      }
      for (const d of items) addRow(d.id, d.title, d.parent ? pathText(d.id) : d.updated, false);
    }

    function applyChoice(id) {
      if (pickerMode === 'parent') return applyParent(id);
      // リンク作成（ページ・チケット共通）：クリックでは選ぶだけ。OKで確定する
      pickedId = id;
      pickList.querySelectorAll('button.doc').forEach(b => b.classList.toggle('sel', b.dataset.id === id));
      $('pickok').disabled = false;
    }

    // ---------- ステータス ----------
    const STATUS_LABEL = { draft: 'Draft', review: 'In review', approved: 'Approved' };
    function statusBadge(st) {
      if (!STATUS_LABEL[st]) return null;
      const b = document.createElement('span');
      b.className = 'st st-' + st;
      b.textContent = STATUS_LABEL[st];
      return b;
    }
    function syncStatusUI() {
      const el = $('docStatus');
      el.value = currentStatus;
      el.dataset.st = currentStatus;
      syncEmojiUI();
    }
    async function applyStatus(st) {
      if (st === currentStatus) return;
      if (!currentId) {   // 未保存の新規ページ：保存時に反映される
        currentStatus = st; syncStatusUI();
        return msg(st ? `ステータスを ${STATUS_LABEL[st]} にしました（保存すると反映されます）` : 'ステータスを解除しました');
      }
      try {
        const r = await fetch(ep + '?action=status', { method: 'POST', body: new URLSearchParams({ id: currentId, status: st }) });
        const j = await readJson(r);
        if (!r.ok || !j.ok) throw new Error(j.error || r.status);
        currentStatus = j.status || '';
        syncStatusUI();
        await refresh();
        revealCurrent();
        msg(currentStatus ? `ステータスを ${STATUS_LABEL[currentStatus]} にしました` : 'ステータスを解除しました');
      } catch (e) {
        syncStatusUI();
        msg('ステータスの変更に失敗しました：' + e.message, true);
      }
    }
    $('docStatus').addEventListener('change', e => applyStatus(e.target.value));

    // 親ページを変更する。保存済みの文書はサーバーに反映し、未保存の新規文書は保存時に反映する
    async function applyParent(pid) {
      closePicker();
      if (pid === currentParent) return;
      if (!currentId) {
        currentParent = pid;
        updateCrumbs();
        return msg(pid ? `親ページを「${titleOf(pid)}」にしました（保存すると反映されます）` : '最上位にしました');
      }
      try {
        const r = await fetch(ep + '?action=move', {
          method: 'POST',
          body: new URLSearchParams({ id: currentId, parent: pid }),
        });
        const j = await readJson(r);
        if (!r.ok || !j.ok) throw new Error(j.error || r.status);
        currentParent = j.parent || '';
        await refresh();
        revealCurrent();
        msg(pid ? `親ページを「${titleOf(pid)}」に変更しました` : '最上位に移動しました');
      } catch (e) {
        msg('親ページの変更に失敗しました：' + e.message, true);
      }
    }

    function applyPageLink(id) {
      if (!id) return;
      const text = $('linktext').value.replace(/\s+/g, ' ').trim();
      const target = editingAnchor;
      closePicker();
      editor.focus();
      if (target && editor.contains(target)) {
        // 編集：同じリンクの行き先と文字を書き換える（文字を変えていなければ、中の書式は残す）
        target.setAttribute('href', '#doc=' + id);
        const newText = text || titleOf(id) || id;
        if (newText !== target.textContent.replace(/\s+/g, ' ').trim()) target.textContent = newText;
        const r = document.createRange(); r.selectNodeContents(target); r.collapse(false);
        const sl = window.getSelection(); sl.removeAllRanges(); sl.addRange(r);
        dirty = true;
        editor.dispatchEvent(new Event('input'));
        msg(`ページリンクを変更しました：${titleOf(id) || id}`);
        updatePop();
        return;
      }
      const sel = window.getSelection();
      sel.removeAllRanges();
      if (savedRange && editor.contains(savedRange.commonAncestorContainer)) sel.addRange(savedRange);
      else { const r = document.createRange(); r.selectNodeContents(editor); r.collapse(false); sel.addRange(r); }
      const range = sel.getRangeAt(0);
      const href = '#doc=' + id;
      if (text && text === savedText && !range.collapsed) {
        // 選択した文字をそのままリンクにする（太字などの書式を保てる）
        document.execCommand('createLink', false, href);
        editor.querySelectorAll('a').forEach(a => {
          const docId = docIdOf(a);
          if (docId) a.setAttribute('href', '#doc=' + docId);
        });
      } else {
        // 文字を書き換えた／選択が無かった：その文字（空ならページタイトル）のリンクを挿入する
        const a = document.createElement('a');
        a.setAttribute('href', href);
        a.textContent = text || titleOf(id) || id;
        range.deleteContents();
        range.insertNode(a);
        range.setStartAfter(a); range.collapse(true);
        sel.removeAllRanges(); sel.addRange(range);
      }
      dirty = true;
      editor.dispatchEvent(new Event('input'));
      msg(`ページリンクを付けました：${titleOf(id) || id}`);
      updatePop();
    }

    function unlinkSelection() {
      const sel = window.getSelection();
      if (!sel.rangeCount || !sel.anchorNode || !editor.contains(sel.anchorNode)) {
        return msg('リンクを解除したい場所を、エディタ内で選択してください', true);
      }
      const targets = new Set();
      const own = anchorAtCaret();
      if (own) targets.add(own);
      editor.querySelectorAll('a').forEach(a => {
        if (sel.containsNode(a, true)) targets.add(a);
      });
      if (!targets.size) return msg('選択範囲にリンクがありません', true);
      targets.forEach(removeAnchor);
      dirty = true;
      msg('リンクを解除しました');
      updatePop();
    }

    // ---------- サイドバー（文書一覧） ----------

    function makeRow(d, depth, flat) {
      const li = document.createElement('li');
      const childCount = (kids.get(d.id) || []).length;
      if (!flat) {
        li.style.paddingLeft = (depth * 14) + 'px';
        if (childCount) {
          const t = document.createElement('button');
          t.className = 'tog';
          t.dataset.toggle = d.id;
          const closed = collapsed.has(d.id);
          t.textContent = closed ? '▶' : '▼';
          t.title = closed ? '子ページを表示' : '子ページを隠す';
          li.append(t);
        } else {
          const sp = document.createElement('span');
          sp.className = 'tog-space';
          li.append(sp);
        }
      }
      const b = document.createElement('button');
      b.className = 'doc' + (d.id === currentId ? ' active' : '');
      b.dataset.id = d.id;
      b.innerHTML = '<span class="t"></span>';
      b.querySelector('.t').textContent = d.title;
      if (d.emoji) {   // 行頭の絵文字（Feed のアイコンのような小さなタイル）
        const ic = document.createElement('span');
        ic.className = 'ic'; ic.textContent = d.emoji; ic.setAttribute('aria-hidden', 'true');
        b.prepend(ic); b.classList.add('has-ic');
      }
      // 一覧にはタイトルだけを出し、更新日時・子ページ数・ステータス・タグ・場所は、マウスを重ねたときのヒントに出す
      const tip = [d.title, '更新：' + d.updated];
      if (childCount) tip.push('子ページ：' + childCount + '件');
      if (d.status) tip.push('ステータス：' + (STATUS_LABEL[d.status] || d.status));
      if ((d.tags || []).length) tip.push(d.tags.map(t => '#' + t).join(' '));
      if (d.parent) tip.push('場所：' + pathText(d.id));
      b.title = tip.join('\n');
      li.append(b);
      return li;
    }

    // ---------- タグ ----------
    function normTags(list) {
      const seen = new Set(), out = [];
      for (let t of list || []) {
        t = String(t).replace(/[<>"'&]/g, '').replace(/^[#＃]+/, '').replace(/\s+/g, ' ').trim().slice(0, 30).trim();
        if (!t || seen.has(t.toLowerCase())) continue;
        seen.add(t.toLowerCase()); out.push(t);
        if (out.length >= 12) break;
      }
      return out;
    }
    function renderTags() {
      const box = $('tagList');
      box.replaceChildren();
      for (const t of currentTags) {
        const chip = document.createElement('span');
        chip.className = 'tm-tag';
        const a = document.createElement('button');
        a.type = 'button'; a.className = 'tg'; a.textContent = '#' + t; a.dataset.tag = t;
        a.title = 'このタグのページを一覧に絞り込む';
        const x = document.createElement('button');
        x.type = 'button'; x.className = 'x'; x.textContent = '×'; x.dataset.rm = t;
        x.title = 'タグ「' + t + '」を外す'; x.setAttribute('aria-label', x.title);
        chip.append(a, x);
        box.append(chip);
      }
      $('tagAdd').hidden = currentTags.length >= 12 || !$('tagInput').hidden;
      const all = new Map();
      for (const d of docs) for (const t of d.tags || []) all.set(t.toLowerCase(), t);
      $('tagSuggest').replaceChildren(...[...all.values()].sort((a, b) => a.localeCompare(b, 'ja')).filter(t => !currentTags.some(c => c.toLowerCase() === t.toLowerCase())).map(t => { const o = document.createElement('option'); o.value = t; return o; }));
      scheduleLayout();
    }
    async function applyTags(next, okMsg) {
      next = normTags(next);
      if (!currentId) {   // 未保存の新規ページ：保存時に反映される
        currentTags = next; renderTags();
        return msg(okMsg + '（保存すると反映されます）');
      }
      try {
        const r = await fetch(ep + '?action=tags', { method: 'POST', body: new URLSearchParams({ id: currentId, tags: JSON.stringify(next) }) });
        const j = await readJson(r);
        if (!r.ok || !j.ok) throw new Error(j.error || r.status);
        currentTags = j.tags || [];
        renderTags();
        await refresh();
        revealCurrent();
        msg(okMsg);
      } catch (e) {
        renderTags();
        msg('タグの変更に失敗しました：' + e.message, true);
      }
    }
    function commitTagInput() {
      const inp = $('tagInput');
      const add = normTags(inp.value.split(/[,、，\n]/));
      inp.value = ''; inp.hidden = true;
      if (add.length) {
        const merged = normTags([...currentTags, ...add]);
        if (merged.length === currentTags.length) { renderTags(); return msg('すでに付いているタグです'); }
        return applyTags(merged, 'タグを追加しました：' + add.map(t => '#' + t).join(' '));
      }
      renderTags();
    }
    $('tagAdd').addEventListener('click', () => {
      const inp = $('tagInput');
      inp.hidden = false; $('tagAdd').hidden = true; scheduleLayout(); inp.focus();
    });
    $('tagInput').addEventListener('keydown', e => {
      if (e.isComposing || e.keyCode === 229) return;
      if (e.key === 'Enter') { e.preventDefault(); commitTagInput(); }
      else if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); $('tagInput').value = ''; $('tagInput').hidden = true; renderTags(); }
    });
    $('tagInput').addEventListener('blur', () => { if (!$('tagInput').hidden) commitTagInput(); });
    $('tagList').addEventListener('click', e => {
      const rm = e.target.closest('button[data-rm]');
      if (rm) return applyTags(currentTags.filter(t => t !== rm.dataset.rm), 'タグ「' + rm.dataset.rm + '」を外しました');
      const tg = e.target.closest('button[data-tag]');
      if (tg) { filterEl.value = '#' + tg.dataset.tag; sideTools.refreshClear(); renderList(); filterEl.scrollIntoView({ block: 'nearest' }); }
    });

    filterEl.addEventListener('input', renderList);   // 絞り込み（Enter／🔍／✕ で発火。lib/ui.rb の sideTools 参照）

    function renderList() {
      const q = filterEl.value.trim().toLowerCase();
      listEl.replaceChildren();
      const empty = text => {
        const li = document.createElement('li');
        li.className = 'empty';
        li.textContent = text;
        listEl.append(li);
      };
      if (q) {   // 絞り込み中は階層を使わず、一致した文書を一覧にする
        // 「#タグ名」ならタグで絞り込み。それ以外はタイトルまたはタグに含まれるもの
        const tagQ = q.startsWith('#') || q.startsWith('＃') ? q.slice(1).trim() : null;
        const hasTag = (d, w) => (d.tags || []).some(t => t.toLowerCase().includes(w));
        const items = docs.filter(d => tagQ !== null ? (!tagQ ? (d.tags || []).length > 0 : hasTag(d, tagQ)) : (d.title.toLowerCase().includes(q) || hasTag(d, q))).sort(treeCmp());
        if (!items.length) return empty('該当する文書がありません');
        for (const d of items) listEl.append(makeRow(d, 0, true));
        return;
      }
      if (!docs.length) return empty('保存済みの文書はありません');
      const walk = (parent, depth) => {
        for (const d of kids.get(parent) || []) {
          listEl.append(makeRow(d, depth, false));
          if ((kids.get(d.id) || []).length && !collapsed.has(d.id)) walk(d.id, depth + 1);
        }
      };
      walk('', 0);
    }

    // 開いている文書が隠れないよう、その親（祖先）を展開してから一覧を描き直す
    function revealCurrent() {
      let changed = false;
      if (currentParent) {
        const chain = [...ancestorsOf(currentParent).map(d => d.id), currentParent];
        for (const id of chain) if (collapsed.delete(id)) changed = true;
      }
      if (changed) saveCollapsed();
      renderList();
    }

    async function refresh() {
      const r = await fetch(ep + '?action=list', { cache: 'no-store' });
      const list = await readJson(r);
      if (!r.ok) throw new Error(list.error || r.status);
      docs = list;
      indexDocs();
      renderList();
      updateCrumbs();
      renderWidgets();
    }

    // ---------- パンくず（親 › 子 › 現在のページ） ----------

    function updateCrumbs() {
      const box = $('crumbs');
      if (!currentParent || !byId.has(currentParent)) { box.hidden = true; scheduleLayout(); return; }
      box.replaceChildren();
      const chain = [...ancestorsOf(currentParent), byId.get(currentParent)];
      for (const d of chain) {
        const b = document.createElement('button');
        b.dataset.id = d.id;
        b.textContent = (d.emoji ? d.emoji + ' ' : '') + d.title;
        box.append(b, document.createTextNode('›'));
      }
      const cur = document.createElement('span');
      cur.className = 'cur';
      cur.textContent = deriveTitle() + (currentId ? '' : '（未保存）');
      box.append(cur);
      box.hidden = false;
      scheduleLayout();   // パンくずが出入りすると、タイトルが下がる／上がる。浮かせているメニュー・更新日時の行も置き直す
    }

    function updateButtons() {
      $('addchild').disabled = !currentId;   // 子ページは、保存済みのページの下にだけ作れる
      const isHome = RESERVED_IDS.includes(currentId);
      $('delBtn').disabled = !currentId || isHome;
      $('delBtn').title = isHome ? 'このページは削除できません' : '開いているページを削除する';
      $('moveBtn').disabled = isHome;        // ホームは最上位に固定
      $('pdfBtn').disabled = !currentId;
      $('mdExportBtn').disabled = !currentId;
      $('histBtn').disabled = !currentId;
      $('blBtn').disabled = !currentId;    // 履歴は、保存済みのページにだけある
      $('copyLink').disabled = !currentId;   // IDは、保存したページにだけ付く
      $('cancelEdit').disabled = !currentId; // 未保存の新規ページには、戻る先がない
    }

    // 最終更新と履歴の件数を表示する（保存済みのページのみ）
    function setMeta(m) {
      docMeta = m || null;
      const has = !!(docMeta && currentId);
      $('metatext').textContent = has ? `最終更新 ${docMeta.updated} ・ 履歴 ${docMeta.revisions}件 ・ ID ${currentId}` : '';   // PDFの先頭用
      $('updText').textContent = has ? '更新 ' + docMeta.updated : '';
      const u = has && docMeta.updater, av = $('updBy');
      av.hidden = !u;
      if (u) { av.textContent = (Array.from(u.name || '?')[0] || '?').toUpperCase(); av.title = '最終更新者：' + u.name; av.setAttribute('aria-label', av.title); }
      $('pmRev').textContent = has ? `履歴 ${docMeta.revisions}件` : '未保存';
      $('pmId').textContent = has ? `ID ${currentId}` : '';
      syncMetaBar();
      scheduleLayout();
    }
    // 最終更新の段：最終更新の情報と、メッセージ（「開きました：Home」など）を並べて出す
    function syncMetaBar() {
      $('docmeta').classList.add('collapsed');   // 案内メッセージは行ではなくポップアップで出す
    }

    // ---------- 表示モード／編集モード ----------

    function setMode(m) {
      mode = m;
      document.body.classList.toggle('mode-view', m === 'view');
      document.body.classList.toggle('mode-edit', m === 'edit');
      editor.contentEditable = m === 'edit' ? 'true' : 'false';
      pop.hidden = true;
      popAnchor = null;
      try { selectImg(null); } catch (e) {}   // 画像の選択を解除（初期化中は未定義のことがある）
      if (m === 'edit') undecorateLinks(); else decorateLinks();
      updateButtons();
      renderWidgets();
      if (m === 'edit') editor.focus();
    }

    const isBlank = () => !(editor.innerText || '').trim() && !editor.querySelector('hr, ' + WIDGET_SEL);

    // ---------- 保存・読み込み ----------

    // タイトルは本文の最初の空でない行から自動で決める（最大60文字）
    function deriveTitle() {
      const src = Array.from(editor.childNodes).map(n =>
        n.nodeType === 3 ? n.textContent : (n.nodeType === 1 && !n.matches(WIDGET_SEL) ? n.innerText : '')).join('\n');
      let line = src.split('\n').map(s => s.trim()).find(s => s) || '';
      if (line === 'ここに入力してください。') line = '';   // 初期の案内文はタイトルにしない
      return Array.from(line).slice(0, 60).join('') || '無題';
    }

    function updateTitleLabel() {
      ensureTitleLine();
      renderWidgets();
      hydrateImages(editor);
      const t = deriveTitle();
      document.title = t + ' - wiki';   // タブ・ブックマーク・履歴に、ページのタイトルを出す
      updateCrumbs();
      updateButtons();
      scheduleLayout();
    }

    // 保存に成功したら true を返す
    async function save() {
      if (saving) return false;
      if (!currentId && isBlank()) {
        msg('本文が空のページは保存できません', true);
        return false;
      }
      saving = true;
      try {
        const r = await fetch(ep + '?action=save', {
          method: 'POST',
          body: new URLSearchParams({
            id: currentId,                 // 空なら新規（ファイル名はサーバーが自動採番）
            parent: currentParent,         // 親は新規作成のときだけ使われる
            status: currentStatus,         // ステータスも新規作成のときだけ使われる
            emoji: currentEmoji,           // 絵文字も新規作成のときだけ使われる
            tags: JSON.stringify(currentTags),   // タグも新規作成のときだけ使われる
            title: deriveTitle(),
            html64: toBase64(serializeEditor()),
          }),
        });
        const j = await readJson(r);
        if (!r.ok || !j.ok) throw new Error(j.error || r.status);
        currentId = j.id;
        currentParent = j.parent || '';
        currentStatus = j.status || '';
        currentEmoji = j.emoji || '';
        currentTags = j.tags || [];
        syncStatusUI();
        renderTags();
        dirty = false;
        dbTables = Object.assign({}, dbTables, j.dbtables || {});
        dbQueries = j.dbqueries || dbQueries;
        refreshDbWidgets();
        syncUrl(j.id, 'replace');
        msg(j.revisions > 1 ? `保存しました：${j.title}（履歴 ${j.revisions}件）` : `保存しました：${j.title}`);
        await refresh();
        revealCurrent();
        updateTitleLabel();
        setMeta({ updated: j.updated, revisions: j.revisions, updater: j.updater });
        updatePop();
        return true;
      } catch (e) {
        msg('保存に失敗しました：' + e.message, true);
        return false;
      } finally {
        saving = false;
      }
    }

    // 文書を開く。開いたあとは必ず閲覧モードになる。opts.force なら同じ文書でも読み直す
    // ---- パーマリンク ----
    const urlFor = id => PERMA_BASE ? PERMA_BASE + id : ep + '?id=' + id;
    const absUrl = id => new URL(id === '@new' ? (PERMA_BASE || ep) + '?new=1' : id ? urlFor(id) : (PERMA_BASE || ep), location.href).href;

    function idFromLocation() {
      const q = new URLSearchParams(location.search).get('id');
      if (q && !RESERVED_IDS.includes(q) && NAME_RE.test(q)) return q;
      if (PERMA_BASE) {
        const bp = new URL(PERMA_BASE, location.href).pathname;
        if (location.pathname.startsWith(bp) && NAME_RE.test(location.pathname.slice(bp.length)) && !RESERVED_IDS.includes(location.pathname.slice(bp.length))) {
          return location.pathname.slice(bp.length);
        }
      }
      return '';
    }

    // アドレスバーを、開いているページのパーマリンクにそろえる（how: 'push' | 'replace'）
    function syncUrl(id, how) {
      window.MetisaUI.navigate(absUrl(id), how, { id });
    }

    async function copyLink() {
      if (!currentId) return;
      const url = absUrl(currentId);
      try {
        await navigator.clipboard.writeText(url);
      } catch (e) {
        const ta = document.createElement('textarea');
        ta.value = url;
        ta.style.cssText = 'position:fixed;opacity:0';
        document.body.append(ta);
        ta.select();
        let ok = false;
        try { ok = document.execCommand('copy'); } catch (e2) { /* 下で案内 */ }
        ta.remove();
        if (!ok) { prompt('このリンクをコピーしてください', url); return; }
      }
      msg('このページのリンクをコピーしました：' + url);
    }

    // ---------- Markdown の取り込み・書き出し ----------
    // 取り込み：.md を新しいページにする（見出し・段落・箇条書き・番号付き・入れ子・表・引用・コード・リンク・太字/斜体/取消線）。
    // 書き出し：開いているページを .md にする／全ページを階層つきの .zip にする。
    const MD = (() => {
      const esc = s => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
      const unesc = s => String(s).replace(/&quot;/g, '"').replace(/&gt;/g, '>').replace(/&lt;/g, '<').replace(/&amp;/g, '&');

      // 同じwikiのページを指すURLなら、ページ内リンク（#doc=ID）にする
      function pageIdOfUrl(u) {
        try {
          const x = new URL(u, location.href);
          if (x.origin !== location.origin) return '';
          const q = x.searchParams.get('id');
          if (q && NAME_RE.test(q) && x.pathname === new URL(ep, location.href).pathname) return q;
          if (PERMA_BASE) {
            const bp = new URL(PERMA_BASE, location.href).pathname;
            if (x.pathname.startsWith(bp)) { const id = x.pathname.slice(bp.length); if (NAME_RE.test(id)) return id; }
          }
        } catch (_) { /* 無視 */ }
        return '';
      }
      function safeUrl(u) {
        u = u.trim();
        if (/^(https?:|mailto:)/i.test(u)) { const id = pageIdOfUrl(u); return id ? '#doc=' + id : u; }
        if (/^#doc=[A-Za-z0-9_-]+$/.test(u)) return u;
        return '';
      }

      // ===== Markdown → HTML =====
      function inline(src) {
        const hold = [];
        const keep = h => { hold.push(h); return '\u0000' + (hold.length - 1) + '\u0000'; };
        let s = String(src);
        s = s.replace(/\\([\\`*_{}\[\]()#+\-.!~|>])/g, (m, c) => keep(esc(c)));
        s = s.replace(/(`+)([\s\S]*?[^`])\1(?!`)/g, (m, q, c) => keep('<code>' + esc(c.trim()) + '</code>'));
        s = esc(s);
        const fmt = t => {
          t = t.replace(/!\[([^\]]*)\]\(([^)\s]+)(?:\s+&quot;[^&]*?&quot;)?\)/g, (m, alt, u) => {   // 画像：取り込めないので、リンクにする
            const url = safeUrl(unesc(u)), label = '🖼 ' + (alt || '画像');
            return keep(url ? `<a href="${esc(url)}">${label}</a>` : label);
          });
          t = t.replace(/\[([^\]]+)\]\(([^)\s]+)(?:\s+&quot;[^&]*?&quot;)?\)/g, (m, label, u) => {
            const url = safeUrl(unesc(u));
            return url ? keep(`<a href="${esc(url)}">${fmt(label)}</a>`) : fmt(label);
          });
          t = t.replace(/&lt;(https?:\/\/[^\s&]+(?:&amp;[^\s&]*)*)&gt;/g, (m, u) => keep(`<a href="${esc(safeUrl(unesc(u)))}">${u}</a>`));
          t = t.replace(/(^|[\s(（])(https?:\/\/[^\s<)）]+)/g, (m, pre, u) => { const url = safeUrl(unesc(u)); return pre + (url ? keep(`<a href="${esc(url)}">${u}</a>`) : u); });
          t = t.replace(/\*\*([^*]+?)\*\*/g, '<b>$1</b>').replace(/__([^_]+?)__/g, '<b>$1</b>');
          t = t.replace(/(^|[^*\w])\*([^*\s][^*]*?)\*(?!\*)/g, '$1<i>$2</i>');
          t = t.replace(/(^|[^\w])_([^_\s][^_]*?)_(?![\w])/g, '$1<i>$2</i>');
          t = t.replace(/~~([^~]+?)~~/g, '<s>$1</s>');
          return t;
        };
        s = fmt(s);
        for (let k = 0; k < 6 && /\u0000\d+\u0000/.test(s); k++) s = s.replace(/\u0000(\d+)\u0000/g, (m, n) => hold[+n]);
        return s;
      }

      const BLOCK_START = /^\s{0,3}(#{1,6}\s|>|(```|~~~)|([-*_])(\s*\3){2,}\s*$|([-*+]|\d+[.)])\s+)/;
      const TABLE_SEP = /^\s*\|?\s*:?-{1,}:?\s*(\|\s*:?-{1,}:?\s*)*\|?\s*$/;
      const splitRow = l => {
        let t = l.trim();
        if (t.startsWith('|')) t = t.slice(1);
        if (t.endsWith('|') && !t.endsWith('\\|')) t = t.slice(0, -1);
        return t.split(/(?<!\\)\|/).map(c => c.trim().replace(/\\\|/g, '|'));
      };
      const indentOf = l => /^[ \t]*/.exec(l)[0].replace(/\t/g, '    ').length;

      function list(lines, i) {
        const first = /^(\s*)([-*+]|\d+[.)])\s+/.exec(lines[i]);
        const base = indentOf(first[1]);
        const ordered = /\d/.test(first[2]);
        const items = [];
        while (i < lines.length) {
          const m = /^(\s*)([-*+]|\d+[.)])\s+(.*)$/.exec(lines[i]);
          if (!m || indentOf(m[1]) < base || indentOf(m[1]) > base + 1 || /\d/.test(m[2]) !== ordered) break;
          let head = m[3];
          const rest = [];
          i++;
          while (i < lines.length) {
            const l = lines[i];
            if (/^\s*$/.test(l)) {   // 空行：次の行がこの項目の続き（深い字下げ）なら含める
              let j = i; while (j < lines.length && /^\s*$/.test(lines[j])) j++;
              if (j < lines.length && indentOf(lines[j]) > base + 1) { rest.push(''); i++; continue; }
              break;
            }
            const lm = /^(\s*)([-*+]|\d+[.)])\s+/.exec(l);
            if (lm && indentOf(lm[1]) <= base + 1) break;   // 次の項目
            if (!lm && indentOf(l) <= base && BLOCK_START.test(l)) break;
            rest.push(l); i++;
          }
          const tk = /^\[( |x|X)\]\s+/.exec(head);
          if (tk) head = (tk[1] === ' ' ? '☐ ' : '☑ ') + head.slice(tk[0].length);
          const min = Math.min(...rest.filter(x => x.trim()).map(indentOf), 1e9);
          const body = rest.map(x => x.trim() ? x.replace(/\t/g, '    ').slice(Math.min(min, indentOf(x))) : '');
          const sub = body.some(x => x.trim()) ? blocks(body) : '';
          items.push('<li>' + inline(head) + sub + '</li>');
        }
        const tag = ordered ? 'ol' : 'ul';
        return [`<${tag}>${items.join('')}</${tag}>`, i];
      }

      function blocks(lines) {
        const out = [];
        let i = 0;
        while (i < lines.length) {
          const l = lines[i];
          if (/^\s*$/.test(l)) { i++; continue; }
          if (/^\s*<!--.*-->\s*$/.test(l)) { i++; continue; }
          let m;
          if ((m = /^\s*(```+|~~~+)/.exec(l))) {
            const fence = m[1], close = new RegExp('^\\s*' + fence[0] + '{' + fence.length + ',}\\s*$'), code = [];
            i++;
            while (i < lines.length && !close.test(lines[i])) code.push(lines[i++]);
            i++;
            out.push('<pre>' + esc(code.join('\n')) + '</pre>');
            continue;
          }
          if ((m = /^\s{0,3}(#{1,6})\s+(.*?)\s*#*\s*$/.exec(l))) { const n = Math.min(3, m[1].length); out.push(`<h${n}>${inline(m[2])}</h${n}>`); i++; continue; }
          if (/^\s{0,3}([-*_])(\s*\1){2,}\s*$/.test(l)) { out.push('<hr>'); i++; continue; }
          if (/^\s{0,3}>/.test(l)) {
            const q = [];
            while (i < lines.length && /^\s{0,3}>/.test(lines[i])) q.push(lines[i++].replace(/^\s{0,3}>\s?/, ''));
            out.push('<blockquote>' + blocks(q) + '</blockquote>');
            continue;
          }
          if (l.includes('|') && i + 1 < lines.length && TABLE_SEP.test(lines[i + 1]) && lines[i + 1].includes('-')) {
            const head = splitRow(l), rows = [];
            i += 2;
            while (i < lines.length && lines[i].includes('|') && !/^\s*$/.test(lines[i])) rows.push(splitRow(lines[i++]));
            const n = head.length, cell = (tag, t) => `<${tag}>${inline(t || '')}</${tag}>`;
            out.push('<table><tbody><tr>' + head.map(c => cell('th', c)).join('') + '</tr>'
              + rows.map(r => '<tr>' + Array.from({ length: n }, (_, k) => cell('td', r[k])).join('') + '</tr>').join('') + '</tbody></table>');
            continue;
          }
          if (/^(\s*)([-*+]|\d+[.)])\s+/.test(l)) { const [h, ni] = list(lines, i); out.push(h); i = ni; continue; }
          const para = [];
          while (i < lines.length && !/^\s*$/.test(lines[i])) {
            if (para.length && BLOCK_START.test(lines[i]) && !/^\s{0,3}([-=])\1*\s*$/.test(lines[i])) break;
            if (para.length && /^\s{0,3}(=+|-+)\s*$/.test(lines[i])) {   // 下線つきの見出し
              const n = lines[i].trim()[0] === '=' ? 1 : 2; i++;
              out.push(`<h${n}>${para.map(inline).join(' ')}</h${n}>`); para.length = 0; break;
            }
            para.push(lines[i++].trim());
          }
          if (para.length) out.push('<p>' + para.map(inline).join('<br>') + '</p>');
        }
        return out.join('');
      }

      // Markdown 全体 → { html, title }。先頭の --- ～ --- （front matter）の title: も読む
      function toHtml(md, fallbackTitle) {
        let text = String(md).replace(/^\uFEFF/, '').replace(/\r\n?/g, '\n');
        let fmTitle = '';
        const fm = /^---\n([\s\S]*?)\n---[ \t]*(?:\n|$)/.exec(text);
        if (fm) { const t = /^title:\s*(.+)$/mi.exec(fm[1]); if (t) fmTitle = t[1].trim().replace(/^["']|["']$/g, ''); text = text.slice(fm[0].length); }
        let html = blocks(text.split('\n'));
        const title = fmTitle || fallbackTitle || '';
        if (!html) html = '<p><br></p>';
        if (title && !/^<h[1-3]>/.test(html)) html = `<h1>${esc(title)}</h1>` + html;   // 先頭が見出しでなければ、タイトルを見出しとして足す
        return html;
      }

      // ===== HTML → Markdown =====
      const escMd = t => t.replace(/\\/g, '\\\\').replace(/\*/g, '\\*').replace(/`/g, '\\`').replace(/\[/g, '\\[').replace(/\]/g, '\\]')
        .replace(/~~/g, '\\~\\~').replace(/(^|[^\w])_|_(?=[^\w]|$)/g, m => m.replace('_', '\\_'));
      const wrapMd = (m, s) => { const t = s.trim(); if (!t) return s; return s.slice(0, s.indexOf(t)) + m + t + m + s.slice(s.indexOf(t) + t.length); };
      const absOf = u => { try { return new URL(u, location.href).href; } catch (_) { return u; } };
      const urlMd = u => u.replace(/\s/g, '%20').replace(/\)/g, '%29');
      const BLOCK_TAGS = /^(P|DIV|H[1-6]|UL|OL|LI|TABLE|PRE|BLOCKQUOTE|HR)$/;

      function imNode(c) {
        if (c.nodeType === 3) return escMd(c.textContent.replace(/\u00a0/g, ' ').replace(/\n/g, ' '));
        if (c.nodeType !== 1) return '';
        const t = c.tagName.toLowerCase(), inner = () => im(c);
        switch (t) {
          case 'br': return '  \n';
          case 'b': case 'strong': return wrapMd('**', inner());
          case 'i': case 'em': return wrapMd('*', inner());
          case 's': case 'strike': case 'del': return wrapMd('~~', inner());
          case 'u': return '<u>' + inner() + '</u>';
          case 'code': return '`' + c.textContent.replace(/`/g, "'") + '`';
          case 'img': { const n = c.getAttribute('data-img'); return n ? `![画像](${urlMd(absOf(imgSrc(n)))})` : ''; }
          case 'a': {
            let href = c.getAttribute('href') || '';
            const key = c.getAttribute('data-ticket');
            if (c.classList.contains('papyru-ticket') && key) href = ticketApi + '?id=' + encodeURIComponent(key);
            else { const m = /^#doc=([A-Za-z0-9_-]+)$/.exec(href); if (m) href = urlFor(m[1]); }
            const label = inner().replace(/\n/g, ' ').trim();
            return href ? `[${label || href}](${urlMd(absOf(href))})` : label;
          }
          default: return inner();
        }
      }
      function im(n) { let s = ''; for (const c of n.childNodes) s += imNode(c); return s; }
      const lineEsc = s => s.replace(/^(#{1,6}\s|[>+\-]\s|\d+[.)]\s)/, '\\$1');
      const inlineText = n => lineEsc(im(n).replace(/[ \t]+\n/g, '\n').replace(/\n{2,}/g, '\n').trim().replace(/\n/g, '  \n'));

      function widgetMd(c) {
        const k = Array.from(c.classList).find(x => /^papyru-/.test(x)) || '';
        if (/^papyru-toc/.test(k)) return '［目次］';
        if (k === 'papyru-children') return '［子ページ一覧］';
        if (k === 'papyru-children-all') return '［子ページ一覧（すべての子孫）］';
        if (k === 'papyru-search') return '［キーワード一覧: ' + (c.getAttribute('data-kw') || '') + '］';
        if (k === 'papyru-db') return '［DB表: ' + (c.getAttribute('data-dbq') || '') + '］';
        if (k === 'papyru-tkproj') return '［チケット: ' + (c.getAttribute('data-tp') || '') + '］';
        if (k === 'papyru-board') return '［ホワイトボード: ' + (c.getAttribute('data-bid') || '') + '］';
        if (k === 'papyru-video') return '［動画: ' + (videoPublicUrl(c.getAttribute('data-vp'), c.getAttribute('data-vid'), c.getAttribute('data-vt')) || '') + '］';
        if (k === 'papyru-map') return '［地図: ' + (c.getAttribute('data-mk') || '') + ' ' + (c.getAttribute('data-lat') || '') + ',' + (c.getAttribute('data-lng') || '') + '］';
        return '';
      }
      function tableMd(t) {
        const rows = Array.from(t.querySelectorAll('tr')).map(tr => Array.from(tr.children).filter(x => /^(TH|TD)$/.test(x.tagName))
          .map(td => im(td).replace(/\n+/g, '<br>').replace(/\|/g, '\\|').trim()));
        if (!rows.length) return '';
        const n = Math.max(...rows.map(r => r.length));
        const fix = r => '| ' + Array.from({ length: n }, (_, k) => r[k] || ' ').join(' | ') + ' |';
        return [fix(rows[0]), '|' + ' --- |'.repeat(n), ...rows.slice(1).map(fix)].join('\n');
      }
      function listMd(l) {
        const ordered = l.tagName === 'OL';
        let k = 0;
        const out = [];
        for (const li of l.children) {
          if (li.tagName !== 'LI') continue;
          k++;
          const marker = ordered ? k + '. ' : '- ', pad = ' '.repeat(marker.length);
          const body = blocksMd(li, true).split('\n');
          out.push(marker + (body[0] || '') + body.slice(1).map(x => x ? '\n' + pad + x : '\n').join(''));
        }
        return out.join('\n');
      }
      function blocksMd(parent, tight) {
        const parts = [];
        let buf = [];
        const flush = () => {
          const s = buf.map(n => im({ childNodes: [n] })).join('').replace(/[ \t]+\n/g, '\n').trim();
          if (s) parts.push(lineEsc(s.replace(/\n{2,}/g, '\n').replace(/\n/g, '  \n')));
          buf = [];
        };
        for (const c of parent.childNodes) {
          if (c.nodeType !== 1 || !BLOCK_TAGS.test(c.tagName)) { buf.push(c); continue; }
          flush();
          const t = c.tagName;
          if (c.className && /papyru-/.test(c.className)) { const w = widgetMd(c); if (w) parts.push(w); continue; }
          if (/^H[1-3]$/.test(t)) { const s = inlineText(c).replace(/\\(?=#)/g, ''); if (s) parts.push('#'.repeat(+t[1]) + ' ' + s); }
          else if (t === 'UL' || t === 'OL') parts.push(listMd(c));
          else if (t === 'BLOCKQUOTE') parts.push(blocksMd(c).split('\n').map(x => x ? '> ' + x : '>').join('\n'));
          else if (t === 'PRE') { const code = c.textContent.replace(/\n$/, ''), f = code.includes('```') ? '````' : '```'; parts.push(f + '\n' + code + '\n' + f); }
          else if (t === 'HR') parts.push('---');
          else if (t === 'TABLE') parts.push(tableMd(c));
          else if (t === 'LI') parts.push(blocksMd(c, true));
          else if (Array.from(c.children).some(x => BLOCK_TAGS.test(x.tagName))) parts.push(blocksMd(c));   // 入れ子の div など
          else { const s = inlineText(c); if (s) parts.push(s); }
        }
        flush();
        return parts.filter(Boolean).join(tight ? '\n' : '\n\n');
      }
      function toMd(html) {
        const body = new DOMParser().parseFromString('<body>' + html, 'text/html').body;
        return blocksMd(body).replace(/\n{3,}/g, '\n\n').trim() + '\n';
      }
      return { toHtml, toMd, esc };
    })();

    const mdTitleOf = html => {   // ページのタイトル＝本文の最初の1行（60文字まで）
      const body = new DOMParser().parseFromString('<body>' + html, 'text/html').body;
      const first = body.firstElementChild;
      const line = ((first ? first.textContent : body.textContent) || '').split('\n').map(x => x.trim()).find(x => x) || '';
      return Array.from(line).slice(0, 60).join('') || '無題';
    };
    const safeName = s => (String(s).replace(/[\\/:*?"<>|\u0000-\u001f]+/g, '_').replace(/\s+/g, ' ').trim().replace(/^\.+/, '') || '無題').slice(0, 80);
    function downloadBlob(blob, name) {
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob); a.download = name;
      document.body.append(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(a.href), 4000);
    }

    // --- 書き出し：開いているページ ---
    function exportMd() {
      if (!currentId && isBlank()) return msg('書き出すページがありません', true);
      const md = MD.toMd(serializeEditor());
      downloadBlob(new Blob([md], { type: 'text/markdown;charset=utf-8' }), safeName(deriveTitle()) + '.md');
      msg('Markdownを書き出しました：' + deriveTitle());
    }

    // --- 書き出し：全ページ（親子の階層をフォルダにした zip） ---
    const crcTable = (() => { const t = new Uint32Array(256); for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xEDB88320 ^ (c >>> 1) : c >>> 1; t[n] = c >>> 0; } return t; })();
    const crc32 = buf => { let c = 0xFFFFFFFF; for (let i = 0; i < buf.length; i++) c = crcTable[(c ^ buf[i]) & 255] ^ (c >>> 8); return (c ^ 0xFFFFFFFF) >>> 0; };
    function makeZip(files) {   // 無圧縮（store）の zip。ファイル名は UTF-8
      const enc = new TextEncoder(), chunks = [], central = [];
      const d = new Date();
      const dosTime = (d.getHours() << 11) | (d.getMinutes() << 5) | (d.getSeconds() >> 1);
      const dosDate = ((d.getFullYear() - 1980) << 9) | ((d.getMonth() + 1) << 5) | d.getDate();
      let offset = 0;
      for (const f of files) {
        const name = enc.encode(f.name), data = f.data, crc = crc32(data);
        const lh = new DataView(new ArrayBuffer(30));
        lh.setUint32(0, 0x04034b50, true); lh.setUint16(4, 20, true); lh.setUint16(6, 0x0800, true); lh.setUint16(8, 0, true);
        lh.setUint16(10, dosTime, true); lh.setUint16(12, dosDate, true); lh.setUint32(14, crc, true);
        lh.setUint32(18, data.length, true); lh.setUint32(22, data.length, true); lh.setUint16(26, name.length, true); lh.setUint16(28, 0, true);
        chunks.push(new Uint8Array(lh.buffer), name, data);
        const ch = new DataView(new ArrayBuffer(46));
        ch.setUint32(0, 0x02014b50, true); ch.setUint16(4, 20, true); ch.setUint16(6, 20, true); ch.setUint16(8, 0x0800, true); ch.setUint16(10, 0, true);
        ch.setUint16(12, dosTime, true); ch.setUint16(14, dosDate, true); ch.setUint32(16, crc, true);
        ch.setUint32(20, data.length, true); ch.setUint32(24, data.length, true); ch.setUint16(28, name.length, true);
        ch.setUint32(42, offset, true);
        central.push(new Uint8Array(ch.buffer), name);
        offset += 30 + name.length + data.length;
      }
      const csize = central.reduce((n, c) => n + c.length, 0);
      const end = new DataView(new ArrayBuffer(22));
      end.setUint32(0, 0x06054b50, true); end.setUint16(8, files.length, true); end.setUint16(10, files.length, true);
      end.setUint32(12, csize, true); end.setUint32(16, offset, true);
      return new Blob([...chunks, ...central, new Uint8Array(end.buffer)], { type: 'application/zip' });
    }
    let exportingAll = false;
    async function exportAllMd() {
      if (exportingAll) return;
      if (!docs.length) return msg('書き出すページがありません', true);
      if (!confirm(`全${docs.length}ページを、親子の階層をフォルダにした Markdown（zip）で書き出します。よろしいですか？`)) return;
      exportingAll = true;
      try {
        const used = new Set(), paths = new Map();
        const uniq = p => { let q = p, n = 2; while (used.has(q.toLowerCase())) q = p.replace(/\.md$/, ` (${n++}).md`); used.add(q.toLowerCase()); return q; };
        const folder = id => { const d = byId.get(id); return d && d.parent && byId.has(d.parent) ? folder(d.parent) + safeName(byId.get(d.parent).title) + '/' : ''; };
        // 親が先になるよう、浅い順に並べて名前を決める
        const depth = d => ancestorsOf(d.id).length;
        for (const d of docs.slice().sort((a, b) => depth(a) - depth(b))) paths.set(d.id, uniq(folder(d.id) + safeName(d.title) + '.md'));
        const files = [], enc = new TextEncoder(), errors = [];
        let done = 0;
        const queue = docs.slice();
        const worker = async () => {
          while (queue.length) {
            const d = queue.shift();
            try {
              const r = await fetch(ep + '?action=load&id=' + encodeURIComponent(d.id), { cache: 'no-store' });
              const j = await readJson(r);
              if (!r.ok || !j.ok) throw new Error(j.error || r.status);
              files.push({ name: paths.get(d.id), data: enc.encode(MD.toMd(j.html || '')) });
            } catch (e) { errors.push(d.title + '：' + e.message); }
            msg(`書き出し中… ${++done} / ${docs.length}`);
          }
        };
        await Promise.all([worker(), worker(), worker(), worker()]);
        if (!files.length) throw new Error(errors[0] || '取得できませんでした');
        files.sort((a, b) => a.name.localeCompare(b.name, 'ja'));
        const ymd = new Date().toISOString().slice(0, 10);
        downloadBlob(makeZip(files), `wiki-${ymd}.zip`);
        msg(`${files.length}ページを書き出しました（wiki-${ymd}.zip）` + (errors.length ? `。${errors.length}件は取得できませんでした：${errors[0]}` : ''), errors.length > 0);
      } catch (e) { msg('書き出しに失敗しました：' + e.message, true); }
      finally { exportingAll = false; }
    }

    // --- 取り込み ---
    async function importMdFiles(fileList) {
      const files = Array.from(fileList).filter(f => /\.(md|markdown|mdown|txt)$/i.test(f.name) || /^text\//.test(f.type));
      if (!files.length) return msg('Markdown（.md）ファイルを選んでください', true);
      if (!MetisaUI.discardOk(dirty, '破棄して取り込みますか？')) return;
      let ok = 0, lastId = '';
      const failed = [];
      for (const f of files) {
        try {
          if (f.size > 2_000_000) throw new Error('ファイルが大きすぎます（2MBまで）');
          const html = MD.toHtml(await f.text(), f.name.replace(/\.[^.]+$/, ''));
          const r = await fetch(ep + '?action=save', { method: 'POST', body: new URLSearchParams({
            id: '', parent: '', status: '', title: mdTitleOf(html), html64: toBase64(html) }) });
          const j = await readJson(r);
          if (!r.ok || !j.ok) throw new Error(j.error || r.status);
          ok++; lastId = j.id;
        } catch (e) { failed.push(f.name + '：' + e.message); }
      }
      try { await refresh(); } catch (_) { /* 一覧は次回読み込み */ }
      if (lastId) { dirty = false; await load(lastId, { force: true }); }
      msg(`${ok}件を取り込みました` + (failed.length ? `。失敗 ${failed.length}件（${failed[0]}）` : ''), failed.length > 0 && !ok);
    }
    $('mdExportBtn').onclick = exportMd;
    $('mdFile').onchange = e => { const fl = Array.from(e.target.files); e.target.value = ''; if (fl.length) importMdFiles(fl); };


    // ---------- 最近の更新（更新日時の新しい順の一覧ページ） ----------
    const rvList = $('rvList');
    const pad2 = n => String(n).padStart(2, '0');
    const ymd = d => `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())}`;
    function parseUpdated(u) { const m = /^(\d{4})-(\d\d)-(\d\d) (\d\d):(\d\d)/.exec(u || ''); return m ? new Date(+m[1], +m[2] - 1, +m[3], +m[4], +m[5]) : null; }
    function dayLabel(d) {
      const t = new Date(), y = new Date(t.getFullYear(), t.getMonth(), t.getDate() - 1);
      const w = '日月火水木金土'[d.getDay()];
      const base = `${d.getFullYear()}年${d.getMonth() + 1}月${d.getDate()}日（${w}）`;
      return ymd(d) === ymd(t) ? '今日　' + base : ymd(d) === ymd(y) ? '昨日　' + base : base;
    }
    function pathOfDoc(d) {   // 親ページのたどり：親 › 子
      const names = ancestorsOf(d.parent || '').map(x => x.title);
      if (d.parent && byId.has(d.parent)) names.push(byId.get(d.parent).title);
      return names.join(' › ');
    }
    function renderRecent() {
      const days = +$('rvRange').value, stf = $('rvStatus').value;
      const now = new Date(), from = days ? new Date(now.getFullYear(), now.getMonth(), now.getDate() - (days - 1)) : null;
      const items = docs.map(d => ({ d, t: parseUpdated(d.updated) })).filter(x => x.t
        && (!from || x.t >= from)
        && (!stf || (stf === 'none' ? !x.d.status : x.d.status === stf)))
        .sort((a, b) => b.t - a.t);
      const n = MetisaUI.recentList(rvList, items.map(({ d, t }) => ({ key: d.id, time: t, title: (d.emoji ? d.emoji + ' ' : '') + d.title, sub: pathOfDoc(d), badge: statusBadge(d.status) })),
        { empty: '該当するページはありません（期間やステータスを変えてみてください）', onOpen: r => load(r.key, { force: true }) });
      $('rvCount').textContent = items.length + ' 件';
    }
    const hideRecent = () => document.body.classList.remove('show-recent');
    async function showRecent(opts = {}) {
      if (!MetisaUI.discardOk(dirty, '破棄して一覧を開きますか？')) return false;
      dirty = false;
      if (mode === 'edit' && currentId) setMode('view');
      try { await refresh(); } catch (e) { msg('一覧の取得に失敗しました：' + e.message, true); }
      document.body.classList.add('show-recent');
      document.title = 'wiki';
      if (window.innerWidth <= 720) document.body.classList.add('side-closed');
      renderRecent(); main.scrollTop = 0;
      if (opts.url !== 'none') { try { history[opts.url === 'replace' ? 'replaceState' : 'pushState']({ view: 'home' }, '', absUrl('')); } catch (e) {} }
      currentId = ''; currentParent = '';
      updateButtons();
      return true;
    }
    $('rvRange').onchange = $('rvStatus').onchange = renderRecent;
    $('rvReload').onclick = async () => { try { await refresh(); renderRecent(); msg('一覧を読み込み直しました'); } catch (e) { msg(e.message, true); } };

    // 文書を開く。成功したら true。opts.force: 同じ文書でも読み直す / opts.url: 'push'(既定)|'replace'|'none'
    async function load(id, opts = {}) {
      if (!id) return false;
      if (!opts.force && id === currentId && !dirty && !document.body.classList.contains('show-recent')) return true;
      if (!MetisaUI.discardOk(dirty, '破棄して開きますか？')) return false;
      try {
        let j;
        if (INITIAL_DOC && INITIAL_DOC.id === id && !opts.force) {   // 最初の1回は、表示のHTMLに入っている内容を使う
          j = INITIAL_DOC;
          INITIAL_DOC = null;
        } else {
          INITIAL_DOC = null;
          const r = await fetch(ep + '?action=load&id=' + encodeURIComponent(id), { cache: 'no-store' });
          j = await readJson(r);
          if (!r.ok || !j.ok) throw new Error(j.error || r.status);
        }
        dbTables = j.dbtables || {};
        dbQueries = j.dbqueries || {};
        hideRecent();
        editor.innerHTML = j.html;
        normalizeWikipediaLinks(editor);
        refreshTicketLinks(editor);
        currentId = j.id;
        currentParent = j.parent || '';
        currentStatus = j.status || '';
        currentEmoji = j.emoji || '';
        currentTags = j.tags || [];
        syncStatusUI();
        renderTags();
        dirty = false;
        setMode('view');
        setMeta({ updated: j.updated, revisions: j.revisions, updater: j.updater });
        updateTitleLabel();
        revealCurrent();
        updatePop();
        main.scrollTop = 0;
        msg(`開きました：${j.title}`);
        if (window.innerWidth <= 720) document.body.classList.add('side-closed');
        if (opts.url !== 'none') syncUrl(j.id, opts.url || 'push');
        return true;
      } catch (e) {
        msg(e.message === 'not found' ? '指定されたページは見つかりません（削除された可能性があります）'
                                      : '読み込みに失敗しました：' + e.message, true);
        return false;
      }
    }

    // 保存して閲覧モードに戻る（変更がなければ保存せずに戻る）
    async function saveAndView() {
      if ((dirty || !currentId) && !(await save())) return;
      setMode('view');
      msg(`閲覧モードにしました：${titleOf(currentId) || deriveTitle()}`);
    }

    // 変更を破棄して閲覧モードに戻る（サーバーに保存されている内容を読み直す）
    async function cancelEdit() {
      if (!currentId) return;
      if (dirty && !confirm('未保存の変更を破棄して、閲覧モードに戻りますか？')) return;
      dirty = false;
      await load(currentId, { force: true });
    }

    // 空の新規文書を開く。parentId を渡すと、その子ページとして作成する
    function startNew(parentId, opts = {}) {
      hideRecent();
      editor.innerHTML = '<h1><br></h1>';
      currentId = '';
      currentParent = parentId;
      currentStatus = '';
      currentEmoji = '';
      currentTags = [];
      syncStatusUI();
      renderTags();
      dirty = false;
      setMeta(null);
      setMode('edit');
      updateTitleLabel();
      revealCurrent();
      updatePop();
      msg(parentId ? `「${titleOf(parentId)}」の子ページを作成します（1行目がタイトルになります）` : '新規ドキュメント');
      if (!opts.noUrl) syncUrl('@new', 'push');
      editor.focus();
    }

    function newDoc() {
      if (!MetisaUI.discardOk(dirty, '破棄して新規作成しますか？')) return;
      startNew('');
    }

    function addChild() {
      if (!currentId) return msg('先に保存してから、子ページを作成してください', true);
      if (!MetisaUI.discardOk(dirty, '破棄して子ページを作成しますか？')) return;
      startNew(currentId);
    }

    async function deleteDoc() {
      if (!currentId) return;
      const id = currentId;
      const title = titleOf(id) || deriveTitle();
      const n = (kids.get(id) || []).length;
      const text = `「${title}」を削除しますか？`
        + (n ? `\n\n子ページ ${n} 件は、ひとつ上の階層に移動します。` : '')
        + '\n\nこのページへのリンクは「見つかりません」になります。';
      if (!confirm(text)) return;
      try {
        const r = await fetch(ep + '?action=delete', {
          method: 'POST',
          body: new URLSearchParams({ id }),
        });
        const j = await readJson(r);
        if (!r.ok || !j.ok) throw new Error(j.error || r.status);
        const back = currentParent;   // 削除後は親ページに戻る（無ければ新規）
        currentId = '';
        dirty = false;
        await refresh();
        if (back && byId.has(back)) await load(back);
        else await showRecent({ url: 'push' });
        msg(`削除しました：${title}`);
      } catch (e) {
        msg('削除に失敗しました：' + e.message, true);
      }
    }

    // ---------- 更新履歴 ----------

    const histDlg = $('histdlg');
    let histRevs = [];     // 版の一覧（新しい順）
    let histSel = null;    // いま表示している版
    let histTab = 'view';  // 'view'（内容）| 'diff'（差分）
    const revCache = new Map();   // rev -> html

    async function getRevHtml(rev) {
      if (revCache.has(rev)) return revCache.get(rev);
      const r = await fetch(ep + '?action=revision&id=' + encodeURIComponent(currentId)
        + '&rev=' + encodeURIComponent(rev), { cache: 'no-store' });
      const j = await readJson(r);
      if (!r.ok || !j.ok) throw new Error(j.error || r.status);
      revCache.set(rev, j.html);
      return j.html;
    }

    // ---- 差分 ----
    // HTML を「行」の配列にする（見出し・箇条書き・表の行ごと）
    function htmlToLines(html) {
      const doc = new DOMParser().parseFromString('<body>' + html + '</body>', 'text/html');
      const out = [];
      const push = (el, prefix) => {
        const c = el.cloneNode(true);
        c.querySelectorAll('br').forEach(b => b.replaceWith('\n'));
        c.querySelectorAll('img').forEach(i => i.replaceWith('［画像］'));
        const lv = (/\bind([1-6])\b/.exec(el.className || '') || [])[1] | 0;
        c.textContent.split('\n').map(x => x.replace(/\s+/g, ' ').trim()).filter(Boolean)
          .forEach(x => out.push('　'.repeat(lv) + prefix + x));
      };
      const BLOCK = { H1: '# ', H2: '## ', H3: '### ', LI: '・', BLOCKQUOTE: '> ', PRE: '', P: '', DIV: '' };
      const walk = (node) => {
        node.childNodes.forEach(ch => {
          if (ch.nodeType === 3) {
            const t = ch.textContent.replace(/\s+/g, ' ').trim();
            if (t) out.push(t);
          } else if (ch.nodeType === 1) {
            const tag = ch.tagName;
            if (ch.classList.contains('papyru-toc') || ch.classList.contains('papyru-toc-2') || ch.classList.contains('papyru-toc-1')) out.push('［目次］');
            else if (ch.classList.contains('papyru-search')) out.push('［キーワード一覧: ' + (ch.getAttribute('data-kw') || '') + '］');
            else if (ch.classList.contains('papyru-tkproj')) out.push('［チケット: ' + (ch.getAttribute('data-tp') || '') + '］');
            else if (ch.classList.contains('papyru-board')) out.push('［ホワイトボード: ' + (ch.dataset.title || ch.getAttribute('data-bid') || '') + '］');
            else if (ch.classList.contains('papyru-video')) out.push('［動画: ' + (videoPublicUrl(ch.getAttribute('data-vp'), ch.getAttribute('data-vid'), ch.getAttribute('data-vt')) || '') + '］');
            else if (ch.classList.contains('papyru-map')) out.push('［地図: ' + (ch.getAttribute('data-mk') || '') + '］');
            else if (ch.classList.contains('papyru-db')) out.push('［DB表: ' + (ch.getAttribute('data-dbq') || '') + '］');
            else if (ch.classList.contains('papyru-children')) out.push('［子ページ一覧］');
            else if (ch.classList.contains('papyru-children-all')) out.push('［子ページ一覧（すべての子孫）］');
            else if (tag === 'HR') out.push('────────');
            else if (tag === 'IMG') out.push('［画像］');
            else if (tag === 'PRE') {   // コードは字下げ・空行をそのまま比べる
              const c = ch.cloneNode(true);
              c.querySelectorAll('br').forEach(b => b.replaceWith('\n'));
              const ls = c.textContent.replace(/\t/g, '    ').split('\n').map(x => x.replace(/\s+$/, ''));
              while (ls.length && !ls[0]) ls.shift();
              while (ls.length && !ls[ls.length - 1]) ls.pop();
              ls.forEach(x => out.push('│ ' + x));
            }
            else if (tag === 'TR') {
              const cells = Array.from(ch.cells).map(c => c.textContent.replace(/\s+/g, ' ').trim());
              out.push('｜' + cells.join('｜') + '｜');
            }
            else if (tag === 'UL' || tag === 'OL' || tag === 'TABLE' || tag === 'THEAD' || tag === 'TBODY') walk(ch);
            else if (tag === 'LI') {
              // 入れ子リストがある場合は、自分の文字と子を分ける
              const own = ch.cloneNode(true);
              own.querySelectorAll('ul,ol').forEach(x => x.remove());
              let depth = 0;
              for (let q = ch.parentNode; q; q = q.parentNode) if (q.tagName === 'LI') depth++;
              push(own, '　'.repeat(depth) + '・');
              ch.querySelectorAll(':scope > ul, :scope > ol').forEach(walk);
            }
            else if (tag in BLOCK) {
              if (ch.querySelector('p,div,ul,ol,table,h1,h2,h3,blockquote')) walk(ch);
              else push(ch, BLOCK[tag]);
            }
            else push(ch, '');
          }
        });
      };
      walk(doc.body);
      return out;
    }

    // 最長共通部分列による差分。ops: {t:'eq'|'del'|'add', s}
    function diffSeq(a, b) {
      let st = 0;
      while (st < a.length && st < b.length && a[st] === b[st]) st++;
      let ea = a.length, eb = b.length;
      while (ea > st && eb > st && a[ea - 1] === b[eb - 1]) { ea--; eb--; }
      const A = a.slice(st, ea), B = b.slice(st, eb);
      const ops = a.slice(0, st).map(s => ({ t: 'eq', s }));
      const n = A.length, m = B.length;
      if (n * m > 4e6) {          // 大きすぎるときは単純に入れ替え扱い
        A.forEach(s => ops.push({ t: 'del', s }));
        B.forEach(s => ops.push({ t: 'add', s }));
      } else {
        const w = m + 1;
        const L = new Uint16Array((n + 1) * w);
        for (let i = n - 1; i >= 0; i--)
          for (let j = m - 1; j >= 0; j--)
            L[i * w + j] = A[i] === B[j] ? L[(i + 1) * w + j + 1] + 1 : Math.max(L[(i + 1) * w + j], L[i * w + j + 1]);
        let i = 0, j = 0;
        while (i < n && j < m) {
          if (A[i] === B[j]) { ops.push({ t: 'eq', s: A[i] }); i++; j++; }
          else if (L[(i + 1) * w + j] >= L[i * w + j + 1]) ops.push({ t: 'del', s: A[i++] });
          else ops.push({ t: 'add', s: B[j++] });
        }
        while (i < n) ops.push({ t: 'del', s: A[i++] });
        while (j < m) ops.push({ t: 'add', s: B[j++] });
      }
      a.slice(ea).forEach(s => ops.push({ t: 'eq', s }));
      return ops;
    }

    // 1行の中で変わった文字の範囲：[[文字列, 変更か], ...] を (旧, 新) の2通りで返す
    function charSegs(x, y) {
      const ops = diffSeq(Array.from(x), Array.from(y));
      const oldS = [], newS = [];
      const add = (arr, ch, chg) => {
        if (arr.length && arr[arr.length - 1][1] === chg) arr[arr.length - 1][0] += ch;
        else arr.push([ch, chg]);
      };
      ops.forEach(o => {
        if (o.t === 'eq') { add(oldS, o.s, false); add(newS, o.s, false); }
        else if (o.t === 'del') add(oldS, o.s, true);
        else add(newS, o.s, true);
      });
      return [oldS, newS];
    }

    function lineEl(kind, segs) {
      const d = document.createElement('div');
      d.className = 'dl ' + kind;
      segs.forEach(([txt, chg]) => {
        if (chg) { const sp = document.createElement('span'); sp.className = 'chg'; sp.textContent = txt; d.append(sp); }
        else d.append(txt);
      });
      return d;
    }

    function renderDiff(oldHtml, newHtml) {
      const box = $('histdiff');
      box.replaceChildren();
      const ops = diffSeq(htmlToLines(oldHtml), htmlToLines(newHtml));
      const nAdd = ops.filter(o => o.t === 'add').length;
      const nDel = ops.filter(o => o.t === 'del').length;
      const sum = document.createElement('div');
      sum.id = 'diffsum';
      if (!nAdd && !nDel) {
        sum.textContent = oldHtml === newHtml ? '差分はありません（同じ内容です）'
          : '文字の内容に違いはありません（書式だけが違います）';
        box.append(sum);
        return;
      }
      sum.textContent = `追加 ${nAdd} 行 ・ 削除 ${nDel} 行`;
      box.append(sum);

      // 削除の連続と追加の連続を並べ、対応する行は文字単位で色を付ける
      const rows = [];   // {kind, segs} | {skip:n}
      for (let i = 0; i < ops.length;) {
        if (ops[i].t === 'eq') { rows.push({ kind: 'eq', segs: [[ops[i].s, false]] }); i++; continue; }
        const dels = [], adds = [];
        while (i < ops.length && ops[i].t === 'del') dels.push(ops[i++].s);
        while (i < ops.length && ops[i].t === 'add') adds.push(ops[i++].s);
        const pair = Math.min(dels.length, adds.length);
        const delSegs = dels.map(x => [[x, true]]), addSegs = adds.map(x => [[x, true]]);
        for (let k = 0; k < pair; k++) {
          if (dels[k].length <= 400 && adds[k].length <= 400) {
            const [o, n] = charSegs(dels[k], adds[k]);
            // 似ていない行まで全部が色付きになるのを避ける：共通部分がほぼ無ければ行全体
            if (o.some(sg => !sg[1])) { delSegs[k] = o; addSegs[k] = n; }
          }
        }
        delSegs.forEach(sg => rows.push({ kind: 'del', segs: sg }));
        addSegs.forEach(sg => rows.push({ kind: 'add', segs: sg }));
      }
      // 変更のない行が続くところは、前後2行だけ残して畳む
      const keep = rows.map(r => r.kind !== 'eq');
      const CTX = 2;
      const show = rows.map((_, i) => { for (let d = -CTX; d <= CTX; d++) if (keep[i + d]) return true; return false; });
      for (let i = 0; i < rows.length;) {
        if (show[i]) { box.append(lineEl(rows[i].kind, rows[i].segs)); i++; continue; }
        let j = i; while (j < rows.length && !show[j]) j++;
        const sk = document.createElement('div');
        sk.className = 'dl skip';
        sk.textContent = `… 変更のない ${j - i} 行 …`;
        box.append(sk);
        i = j;
      }
    }

    async function refreshDiff() {
      const box = $('histdiff');
      if (!histSel) { box.replaceChildren(); return; }
      const idx = histRevs.findIndex(v => v.rev === histSel.rev);
      const mode = $('diffbase').value;
      try {
        let oldHtml, newHtml, label;
        if (mode === 'latest') {
          if (idx === 0) { box.textContent = 'これが現在の版です。古い版を選ぶと、現在の版との差分を表示します'; return; }
          oldHtml = await getRevHtml(histSel.rev);
          newHtml = await getRevHtml(histRevs[0].rev);
          label = `${histSel.at} → ${histRevs[0].at}（現在）`;
        } else {
          newHtml = await getRevHtml(histSel.rev);
          if (idx >= 0 && idx < histRevs.length - 1) {
            oldHtml = await getRevHtml(histRevs[idx + 1].rev);
            label = `${histRevs[idx + 1].at} → ${histSel.at}`;
          } else {
            oldHtml = '';
            label = `（最初の版です）→ ${histSel.at}`;
          }
        }
        if (!histSel || idx < 0 || histSel.rev !== histRevs[idx].rev) return;
        renderDiff(oldHtml, newHtml);
        const head = document.createElement('div');
        head.style.cssText = 'font-size:12px;color:#777;padding:0 14px 2px';
        head.textContent = '比較：' + label;
        box.prepend(head);
      } catch (e) {
        box.textContent = '差分の取得に失敗しました：' + e.message;
      }
    }

    function setHistTab(tab) {
      histTab = tab;
      $('tabView').classList.toggle('on', tab === 'view');
      $('tabDiff').classList.toggle('on', tab === 'diff');
      $('histview').hidden = tab !== 'view';
      $('histdiff').hidden = tab !== 'diff';
      $('diffbase').hidden = tab !== 'diff';
      if (tab === 'diff') refreshDiff();
    }

    async function openHistory() {
      if (!currentId) return;
      try {
        const r = await fetch(ep + '?action=history&id=' + encodeURIComponent(currentId), { cache: 'no-store' });
        const j = await readJson(r);
        if (!r.ok || !j.ok) throw new Error(j.error || r.status);
        histRevs = j.revisions;
        histSel = null;
        revCache.clear();
        setHistTab('view');
        $('histtitle').textContent = `更新履歴：${titleOf(currentId) || deriveTitle()}`;
        $('histview').textContent = '';
        $('histinfo').textContent = '';
        $('histrestore').disabled = true;
        histDlg.hidden = false;
        renderHistory();
        if (histRevs.length) await showRevision(histRevs[0].rev);
      } catch (e) {
        msg('履歴の取得に失敗しました：' + e.message, true);
      }
    }

    function closeHistory() {
      histDlg.hidden = true;
      histSel = null;
    }

    function renderHistory() {
      const ul = $('histlist');
      ul.replaceChildren();
      if (!histRevs.length) {
        const li = document.createElement('li');
        li.className = 'empty';
        li.textContent = '履歴はまだありません';
        ul.append(li);
        return;
      }
      histRevs.forEach((v, i) => {
        const li = document.createElement('li');
        const b = document.createElement('button');
        b.className = 'doc' + (histSel && histSel.rev === v.rev ? ' active' : '');
        b.dataset.rev = v.rev;
        b.innerHTML = '<span class="t"></span><span class="d"></span>';
        b.querySelector('.t').textContent = v.at;
        if (i === 0) {
          const tag = document.createElement('span');
          tag.className = 'cur-tag';
          tag.textContent = '現在';
          b.querySelector('.t').append(tag);
        }
        b.querySelector('.d').textContent = [v.by, v.note || v.title].filter(Boolean).join(' ・ ');
        li.append(b);
        ul.append(li);
      });
    }

    async function showRevision(rev) {
      try {
        const r = await fetch(ep + '?action=revision&id=' + encodeURIComponent(currentId)
          + '&rev=' + encodeURIComponent(rev), { cache: 'no-store' });
        const j = await readJson(r);
        if (!r.ok || !j.ok) throw new Error(j.error || r.status);
        const isLatest = histRevs.length > 0 && histRevs[0].rev === rev;
        histSel = { rev, at: j.at, html: j.html, isLatest };
        $('histview').innerHTML = j.html;   // サーバーで許可タグだけに整えた内容
        hydrateImages($('histview'));
        $('histview').scrollTop = 0;
        $('histinfo').textContent = [j.at, j.by, j.note].filter(Boolean).join(' ・ ') + (isLatest ? '（現在の版）' : '');
        $('histrestore').disabled = isLatest;
        renderHistory();
        if (histTab === 'diff') refreshDiff();
      } catch (e) {
        $('histinfo').textContent = '版の取得に失敗しました：' + e.message;
      }
    }

    // 選んだ版の内容を編集モードで読み込む。保存すると、新しい版として履歴に加わる
    function restoreRevision() {
      if (!histSel || histSel.isLatest) return;
      if (!MetisaUI.discardOk(dirty, 'この版の内容で置き換えますか？')) return;
      const { at, html } = histSel;
      closeHistory();
      editor.innerHTML = html;
      normalizeWikipediaLinks(editor);
      dirty = true;
      setMode('edit');
      updateTitleLabel();
      msg(`${at} の版を読み込みました。保存すると、新しい版として記録されます`);
    }

    // ---------- イベント ----------

    // ツールバー：mousedownで選択範囲を失わないようにする
    document.querySelectorAll('[data-cmd]').forEach(btn => {
      btn.addEventListener('mousedown', e => {
        e.preventDefault();
        const cmd = btn.dataset.cmd;
        let arg = btn.dataset.arg ?? null;
        if (cmd === 'createLink') {
          arg = prompt('リンク先URL（https://… ）');
          if (!arg) return;
        }
        document.execCommand(cmd, false, arg);
        editor.focus();
      });
    });

    // ---------- URLリンク（Ctrl+K） ----------
    // 選択した文字をリンクにする。リンク上にカーソルがあれば、そのリンク先を編集する。
    // 何も選んでいなければ、入力したURLそのものをリンクとして挿入する。
    function normalizeUrl(u) {
      u = u.trim();
      if (!u) return '';
      if (/^(https?:\/\/|mailto:|\/|#)/i.test(u)) return u;
      if (/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(u)) return 'mailto:' + u;
      return 'https://' + u.replace(/^\/+/, '');
    }
    function linkShortcut() {
      const sel = getSelection();
      if (!sel.rangeCount || !editor.contains(sel.anchorNode)) return;
      const range = sel.getRangeAt(0).cloneRange();
      const a0 = closestIn(sel.anchorNode, 'a');
      const cur = a0 ? (a0.getAttribute('href') || '') : '';
      const input = prompt('リンク先URL（https://… ）', cur);
      if (input === null) return;
      const url = normalizeUrl(input);
      editor.focus();
      sel.removeAllRanges(); sel.addRange(range);
      if (!url) {   // 空で決定：既存のリンクを解除
        if (a0) { removeAnchor(a0); editor.dispatchEvent(new Event('input')); }
        return;
      }
      if (a0 && range.collapsed) { a0.setAttribute('href', url); }
      else if (range.collapsed) {
        const a = document.createElement('a');
        a.href = url; a.textContent = url;
        range.insertNode(a);
        range.setStartAfter(a); range.collapse(true);
        sel.removeAllRanges(); sel.addRange(range);
      } else {
        document.execCommand('createLink', false, url);
      }
      editor.dispatchEvent(new Event('input'));
    }
    $('urlLinkBtn').addEventListener('mousedown', e => { e.preventDefault(); linkShortcut(); });
    editor.addEventListener('keydown', e => {
      if (mode !== 'edit' || e.isComposing || (e.target.closest && e.target.closest(WIDGET_SEL))) return;
      if ((e.ctrlKey || e.metaKey) && !e.shiftKey && !e.altKey && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        linkShortcut();
      }
    });

    // ---------- コードブロック ----------
    const closestIn = (node, sel) => {
      const el = node && (node.nodeType === 3 ? node.parentNode : node);
      const f = el && el.closest ? el.closest(sel) : null;
      return f && editor.contains(f) ? f : null;
    };

    function toggleCodeBlock() {
      const s = getSelection();
      if (!s.rangeCount || !editor.contains(s.anchorNode)) { editor.focus(); return; }
      if (closestIn(s.anchorNode, 'pre')) {
        document.execCommand('formatBlock', false, 'p');
      } else {
        const before = new Set(editor.querySelectorAll('pre'));
        document.execCommand('formatBlock', false, 'pre');
        // 複数の段落を選んだときは、ひとつのコードブロックにまとめる
        const made = Array.from(editor.querySelectorAll('pre')).filter(x => !before.has(x));
        made.forEach(pre => {
          if (!pre.isConnected) return;
          let n;
          while ((n = pre.nextElementSibling) && made.includes(n)) {
            pre.append(document.createElement('br'));
            while (n.firstChild) pre.append(n.firstChild);
            n.remove();
          }
        });
      }
      editor.focus();
      editor.dispatchEvent(new Event('input'));
    }

    // ---------- Markdown風の入力：行頭の「# 」「## 」「### 」で見出し、「* 」「- 」「+ 」で箇条書き、「1. 」で番号付きリスト ----------
    const MD_BULLET = /^[*＊\-－+＋]$/;
    const MD_NUMBER = /^[0-9０-９]{1,3}[.．)）]$/;
    const MD_HEAD = /^[#＃]{1,3}$/;                                       // # ## ### → 見出し1〜3
    // typed=true：キー押下時（空白はまだ入っていない）／false：入力後（末尾に空白がある）。Firefoxではkeydown側が確実に効く
    function mdConvert(typed) {
      if (mode !== 'edit') return false;
      const sel = getSelection();
      if (!sel.rangeCount || !sel.isCollapsed || !editor.contains(sel.anchorNode)) return false;
      let blk = sel.anchorNode;
      while (blk && blk.parentNode !== editor) blk = blk.parentNode;       // エディタ直下のブロック（リスト・表・コードの中は対象外）
      if (blk && (blk.nodeType === 3 || (blk.nodeType === 1 && !/^(P|DIV|H[1-6]|UL|OL|TABLE|PRE|BLOCKQUOTE|HR)$/.test(blk.tagName)))) {
        // Firefox等：エディタ直下の裸のテキスト行を、<br>やブロックの区切りまでDIVで包む
        const isBr = n => n.nodeType === 1 && /^(BR|P|DIV|H[1-6]|UL|OL|TABLE|PRE|BLOCKQUOTE|HR)$/.test(n.tagName);
        let a = blk, z = blk;
        while (a.previousSibling && !isBr(a.previousSibling)) a = a.previousSibling;
        while (z.nextSibling && !isBr(z.nextSibling)) z = z.nextSibling;
        const an = sel.anchorNode, ao = sel.anchorOffset;
        const wrap = document.createElement('div');
        editor.insertBefore(wrap, a);
        for (let n = a; n; ) { const nx = n === z ? null : n.nextSibling; wrap.append(n); n = nx; }
        const r0 = document.createRange(); r0.setStart(an, ao); r0.collapse(true);
        sel.removeAllRanges(); sel.addRange(r0);
        blk = wrap;
      }
      if (!blk || blk.nodeType !== 1 || !/^(P|DIV)$/.test(blk.tagName) || blk.matches(WIDGET_SEL) || blk.querySelector('img, a, table')) return false;
      const t = blk.textContent.replace(/[ \u00a0\u3000]+$/, '');
      if (typed) {                                                        // キャレットが行末にあること
        const tail = document.createRange(); tail.selectNodeContents(blk); tail.setStart(sel.anchorNode, sel.anchorOffset);
        if (tail.toString() !== '' || blk.textContent !== t) return false;
      } else if (blk.textContent === t) return false;                     // 末尾が空白でない
      if (MD_HEAD.test(t)) {                                              // 見出し：段落をそのまま見出しに置き換える
        const h = document.createElement('h' + t.length);
        h.append(document.createElement('br'));
        editor.replaceChild(h, blk);
        const hr = document.createRange(); hr.setStart(h, 0); hr.collapse(true);
        sel.removeAllRanges(); sel.addRange(hr);
        syncBlockSel();
        return true;
      }
      const kind = MD_BULLET.test(t) ? 'insertUnorderedList' : MD_NUMBER.test(t) ? 'insertOrderedList' : '';
      if (!kind) return false;
      // 記号を消して、その段落をそのままリスト（空の1項目）に置き換え、カーソルを項目の中に置く
      const list = document.createElement(kind === 'insertOrderedList' ? 'ol' : 'ul');
      const li = document.createElement('li');
      li.append(document.createElement('br'));
      list.append(li);
      editor.replaceChild(list, blk);
      const r = document.createRange(); r.setStart(li, 0); r.collapse(true);
      sel.removeAllRanges(); sel.addRange(r);
      return true;
    }
    editor.addEventListener('keydown', e => {
      if (e.isComposing || e.keyCode === 229 || e.ctrlKey || e.metaKey || e.altKey) return;
      if (e.key === ' ' || e.key === '\u3000') { if (mdConvert(true)) e.preventDefault(); }
    });
    editor.addEventListener('input', e => {
      if (e.isComposing || !/^[ \u00a0\u3000]$/.test(e.data || '')) return;
      mdConvert(false);
    });


    // ---------- タイトル行（先頭は必ず見出し1）と、ページメニュー・メタ行 ----------
    const INLINE_TAGS = new Set(['A', 'B', 'I', 'U', 'S', 'STRONG', 'EM', 'SPAN', 'CODE', 'BR', 'FONT', 'SUB', 'SUP', 'MARK', 'DEL', 'INS', 'SMALL']);
    const TEXT_BLOCKS = new Set(['P', 'DIV', 'H2', 'H3', 'H4', 'H5', 'H6', 'BLOCKQUOTE']);
    function ensureTitleLine() {
      const first = editor.firstChild;
      if (first && first.nodeType === 1 && first.tagName === 'H1') return;
      const sel = getSelection();
      let anchor = null, off = 0;
      if (sel.rangeCount && editor.contains(sel.anchorNode)) { anchor = sel.anchorNode; off = sel.anchorOffset; }
      const h = document.createElement('h1');
      const isWidget = n => n.nodeType === 1 && n.matches(WIDGET_SEL);
      const hasBlock = n => !!n.querySelector('p, div, h1, h2, h3, ul, ol, table, pre, blockquote, hr, ' + WIDGET_SEL);
      let node = first, replaced = null;
      while (node && node.nodeType === 3 && !node.textContent.trim()) node = node.nextSibling;
      if (!node) {                                              // 空：空のタイトル行を作る
        h.innerHTML = '<br>';
        editor.insertBefore(h, editor.firstChild);
      } else if (node.nodeType === 3 || (node.nodeType === 1 && INLINE_TAGS.has(node.tagName) && !isWidget(node))) {
        // 先頭の文字（ブロックに入っていない部分）を、見出し1にまとめる
        editor.insertBefore(h, node);
        while (h.nextSibling && (h.nextSibling.nodeType === 3 || (h.nextSibling.nodeType === 1 && INLINE_TAGS.has(h.nextSibling.tagName) && !isWidget(h.nextSibling)))) h.appendChild(h.nextSibling);
      } else if (node.nodeType === 1 && TEXT_BLOCKS.has(node.tagName) && !isWidget(node) && !hasBlock(node)) {
        while (node.firstChild) h.appendChild(node.firstChild);   // 中身ごと見出し1へ（文字の位置を保つため移し替える）
        if (!h.firstChild) h.innerHTML = '<br>';
        node.replaceWith(h); replaced = node;
      } else if (node.nodeType === 1 && node.tagName === 'PRE') {
        h.textContent = node.textContent.replace(/\s+/g, ' ').trim();
        if (!h.firstChild) h.innerHTML = '<br>';
        node.replaceWith(h); replaced = node;
      } else {                                                  // 表・リスト・画像・ウィジェットなどが先頭：その前に空のタイトル行を足す
        h.innerHTML = '<br>';
        editor.insertBefore(h, editor.firstChild);
      }
      if (mode === 'edit' && document.activeElement === editor) {
        try {
          if (anchor && editor.contains(anchor)) sel.collapse(anchor, Math.min(off, anchor.nodeType === 3 ? anchor.length : anchor.childNodes.length));
          else { const r = document.createRange(); r.selectNodeContents(h); r.collapse(false); sel.removeAllRanges(); sel.addRange(r); }
        } catch (e) {}
      }
    }

    // ---------- 絵文字アイコン ----------
    const EMOJI_SET = ['📄','📝','📘','📚','📖','📒','📑','🗂️','📁','📌','📎','🔖','💡','⭐','🔥','✅','⚠️','❓','❗','🎯','🚀','🛠️','⚙️','🔧','🔒','🔑','🧪','🧭','🗺️','📅','⏰','📊','📈','💬','📣','🤝','👥','🙋','🏠','🌱','🎉','🎨','🎵','📷','🎬','🍙','☕','🍺','🐱','🐶','🌸','☀️','🌙','⛰️','🚃','✈️','💻','📱','🖥️','📡','💾','🧾','💴','🏷️'];
    const emojiBtn = $('emojiBtn'), emojiPop = $('emojiPop'), pageIcon = $('pageicon');
    function syncEmojiUI() {
      emojiBtn.textContent = currentEmoji || '☺';
      emojiBtn.classList.toggle('has', !!currentEmoji);
      pageIcon.textContent = currentEmoji;
      pageIcon.hidden = !currentEmoji;
      if (typeof scheduleLayout === 'function') scheduleLayout();
    }
    async function applyEmoji(e) {
      e = (e || '').trim();
      if (e === currentEmoji) return;
      if (!currentId) {   // 未保存の新規ページ：保存時に反映される
        currentEmoji = e; syncEmojiUI();
        return msg(e ? '絵文字を設定しました（保存すると反映されます）' : '絵文字を外しました');
      }
      try {
        const r = await fetch(ep + '?action=emoji', { method: 'POST', body: new URLSearchParams({ id: currentId, emoji: e }) });
        const j = await readJson(r);
        if (!r.ok || !j.ok) throw new Error(j.error || r.status);
        currentEmoji = j.emoji || '';
        syncEmojiUI();
        await refresh();
        revealCurrent();
        msg(currentEmoji ? '絵文字を設定しました' : '絵文字を外しました');
      } catch (err) {
        syncEmojiUI();
        msg('絵文字の変更に失敗しました：' + err.message, true);
      }
    }
    function closeEmojiPop() { emojiPop.hidden = true; }
    function openEmojiPop() {
      const grid = $('emojiGrid');
      grid.replaceChildren();
      for (const e of EMOJI_SET) {
        const b = document.createElement('button');
        b.type = 'button'; b.textContent = e; if (e === currentEmoji) b.className = 'sel';
        b.onclick = () => { closeEmojiPop(); applyEmoji(e); };
        grid.append(b);
      }
      $('emojiInput').value = '';
      emojiPop.hidden = false;
      const r = emojiBtn.getBoundingClientRect();
      emojiPop.style.left = Math.max(8, Math.min(r.left, innerWidth - emojiPop.offsetWidth - 8)) + 'px';
      emojiPop.style.top = Math.min(r.bottom + 6, innerHeight - emojiPop.offsetHeight - 8) + 'px';
      $('emojiInput').focus();
    }
    emojiBtn.addEventListener('click', e => { e.stopPropagation(); emojiPop.hidden ? openEmojiPop() : closeEmojiPop(); });
    $('emojiSet').onclick = () => {
      const v = $('emojiInput').value.trim();
      if (!v) return;
      const first = Array.from(v)[0];
      if (!first || first.codePointAt(0) <= 0xFF) return msg('絵文字を入力してください（文字や数字だけのものは設定できません）', true);
      closeEmojiPop(); applyEmoji(v);
    };
    $('emojiInput').addEventListener('keydown', e => { if (e.key === 'Enter' && !e.isComposing) { e.preventDefault(); $('emojiSet').click(); } if (e.key === 'Escape') { e.stopPropagation(); closeEmojiPop(); emojiBtn.focus(); } });
    $('emojiClear').onclick = () => { closeEmojiPop(); applyEmoji(''); };
    document.addEventListener('click', e => { if (!emojiPop.hidden && !emojiPop.contains(e.target)) closeEmojiPop(); });

    // タイトル行の横にページメニュー、下にステータス・更新日時の行を、本文の上へ浮かせて置く
    const pagetools = $('pagetools'), titlemeta = $('titlemeta');
    let layoutRaf = 0;
    function layoutTitleUi() {
      const h = editor.firstElementChild;
      const show = !!(h && h.tagName === 'H1' && editor.offsetParent !== null);
      pagetools.hidden = titlemeta.hidden = !show;
      pageIcon.hidden = !show || !currentEmoji;
      if (!show) return;
      const mr = main.getBoundingClientRect(), hr = h.getBoundingClientRect();
      const top = hr.top - mr.top + main.scrollTop, left = hr.left - mr.left + main.scrollLeft;
      const lh = parseFloat(getComputedStyle(h).lineHeight) || hr.height;
      pagetools.style.top = Math.round(top + Math.max(0, (lh - pagetools.offsetHeight) / 2)) + 'px';
      pagetools.style.left = Math.round(left + hr.width - pagetools.offsetWidth) + 'px';
      if (!pageIcon.hidden) {   // 絵文字タイルは、タイトルの左（本文の左余白）に置く
        pageIcon.style.top = Math.round(top + Math.max(0, (lh - 40) / 2)) + 'px';
        pageIcon.style.left = Math.max(4, Math.round(left - 52)) + 'px';
      }
      titlemeta.style.top = Math.round(top + hr.height + 8) + 'px';
      titlemeta.style.left = Math.round(left) + 'px';
      titlemeta.style.width = Math.max(120, Math.round(hr.width)) + 'px';
      const want = Math.max(window.matchMedia('(max-width: 720px)').matches ? 38 : 40, Math.round(titlemeta.offsetHeight + 16));
      if (editor.style.getPropertyValue('--tm-gap') !== want + 'px') editor.style.setProperty('--tm-gap', want + 'px');
    }
    function scheduleLayout() { cancelAnimationFrame(layoutRaf); layoutRaf = requestAnimationFrame(layoutTitleUi); }
    window.addEventListener('resize', scheduleLayout);
    if (window.ResizeObserver) { const ro = new ResizeObserver(scheduleLayout); ro.observe(editor); ro.observe(main); }

    const pageMenu = $('pageMenu'), pageMenuBtn = $('pageMenuBtn');
    function togglePageMenu(open) {
      pageMenu.hidden = !open;
      pageMenuBtn.setAttribute('aria-expanded', open ? 'true' : 'false');
      if (open) { const f = pageMenu.querySelector('.pm-item:not(:disabled):not(.view-only), .pm-item:not(:disabled)'); if (f && f.offsetParent) f.focus(); }
    }
    pageMenuBtn.addEventListener('click', e => { e.stopPropagation(); togglePageMenu(pageMenu.hidden); });
    pageMenu.addEventListener('click', e => { if (e.target.closest('button')) togglePageMenu(false); });
    document.addEventListener('click', e => { if (!pageMenu.hidden && !pagetools.contains(e.target)) togglePageMenu(false); });
    document.addEventListener('keydown', e => { if (e.key === 'Escape' && !pageMenu.hidden) { togglePageMenu(false); pageMenuBtn.focus(); } });

    // ---------- 段落スタイル（プルダウン） ----------
    const blockSel = $('blockSel');
    let lastEditorRange = null;       // プルダウンに触る前の、エディタ内の選択範囲
    function currentBlock() {
      const s = getSelection();
      if (!s.rangeCount || !editor.contains(s.anchorNode)) return null;
      if (closestIn(s.anchorNode, 'pre')) return 'code';
      for (const t of ['h1', 'h2', 'h3', 'blockquote']) if (closestIn(s.anchorNode, t)) return t;
      return 'p';
    }
    function syncBlockSel() {
      const b = currentBlock();
      const f = editor.firstElementChild, a = getSelection().anchorNode;
      const inTitle = !!(f && f.tagName === 'H1' && a && f.contains(a));   // タイトル行は見出し1に固定
      blockSel.disabled = inTitle;
      if (inTitle) blockSel.value = 'h1';
      else if (b && document.activeElement !== blockSel) blockSel.value = b;
    }
    document.addEventListener('selectionchange', () => {
      const s = getSelection();
      if (s.rangeCount && editor.contains(s.anchorNode)) lastEditorRange = s.getRangeAt(0).cloneRange();
      syncBlockSel();
    });
    blockSel.addEventListener('change', () => {
      const v = blockSel.value;
      editor.focus();
      if (lastEditorRange && editor.contains(lastEditorRange.commonAncestorContainer)) {
        const s = getSelection(); s.removeAllRanges(); s.addRange(lastEditorRange);
      }
      const inPre = !!(getSelection().rangeCount && closestIn(getSelection().anchorNode, 'pre'));
      if (v === 'code') { if (!inPre) toggleCodeBlock(); }
      else {
        if (inPre) toggleCodeBlock();                       // いったん本文に戻す
        if (!inPre || v !== 'p') document.execCommand('formatBlock', false, v);
      }
      editor.focus();
      editor.dispatchEvent(new Event('input'));
      syncBlockSel();
    });

    // ---------- ツールバーのタブ（書式 / 挿入 / 表 / ウィジェット） ----------
    const TAB_IDS = ['fmt', 'ins', 'tbl', 'part'];
    function setTab(t) {
      if (!TAB_IDS.includes(t)) t = 'fmt';
      TAB_IDS.forEach(id => {
        const on = id === t;
        const btn = $('tabbtn-' + id);
        btn.setAttribute('aria-selected', on ? 'true' : 'false');
        btn.tabIndex = on ? 0 : -1;
        $('tab-' + id).hidden = !on;
      });
      try { localStorage.setItem('wiki_tab', t); } catch (e) { /* 保存できなくても動く */ }
    }
    document.querySelectorAll('.tabs .tab').forEach(btn => {
      btn.addEventListener('mousedown', e => { e.preventDefault(); setTab(btn.dataset.tab); });   // 選択範囲を失わない
      btn.addEventListener('click', () => setTab(btn.dataset.tab));                                 // キーボード操作
      btn.addEventListener('keydown', e => {
        const i = TAB_IDS.indexOf(btn.dataset.tab);
        const n = e.key === 'ArrowRight' ? i + 1 : e.key === 'ArrowLeft' ? i - 1 : null;
        if (n === null) return;
        e.preventDefault();
        const t = TAB_IDS[(n + TAB_IDS.length) % TAB_IDS.length];
        setTab(t); $('tabbtn-' + t).focus();
      });
    });
    let savedTab = 'fmt';
    try { savedTab = localStorage.getItem('wiki_tab') || 'fmt'; } catch (e) { /* 既定のまま */ }
    setTab(savedTab);

    // 行の先頭にある文字ノード（行は <br> で区切られている）
    function lineStartNodes(pre, range) {
      const out = [];
      const w = document.createTreeWalker(pre, NodeFilter.SHOW_TEXT);
      for (let n = w.nextNode(); n; n = w.nextNode()) {
        const prev = n.previousSibling;
        if (n.parentNode === pre && (!prev || prev.nodeName === 'BR') && range.intersectsNode(n)) out.push(n);
      }
      return out;
    }

    // コードブロックの中の Tab / Shift+Tab。範囲選択があれば、選んだ行をまとめて字下げする
    function codeIndent(pre, dir) {
      const sel = getSelection();
      const r = sel.getRangeAt(0);
      if (dir > 0 && r.collapsed) { document.execCommand('insertText', false, '\t'); return; }
      const nodes = lineStartNodes(pre, r);
      nodes.forEach(n => {
        if (dir > 0) n.insertData(0, '\t');
        else {
          const m = /^(\t| {1,4})/.exec(n.data);
          if (m) n.deleteData(0, m[0].length);
        }
      });
      if (nodes.length) editor.dispatchEvent(new Event('input'));
    }

    // 空行で Enter を押すと、コードブロックを抜けて下に段落を作る
    editor.addEventListener('keydown', e => {
      if (e.key !== 'Enter' || e.shiftKey || e.ctrlKey || e.altKey || e.metaKey || e.isComposing || mode !== 'edit') return;
      const sel = getSelection();
      if (!sel.rangeCount || !sel.isCollapsed) return;
      const pre = closestIn(sel.anchorNode, 'pre');
      if (!pre) return;
      const tail = document.createRange();
      tail.setStart(sel.anchorNode, sel.anchorOffset);
      tail.setEnd(pre, pre.childNodes.length);
      const last = pre.lastChild, prev = last && last.previousSibling;
      const onEmptyLastLine = tail.toString() === '' && last && last.nodeName === 'BR' && (!prev || prev.nodeName === 'BR');
      if (!onEmptyLastLine) return;
      e.preventDefault();
      last.remove();                                   // 空行の目印
      if (prev && prev.nodeName === 'BR') prev.remove();   // 直前の改行
      const para = document.createElement('p');
      para.append(document.createElement('br'));
      if (!pre.textContent.trim()) { pre.replaceWith(para); } else { pre.after(para); }
      placeCaret(para);
      editor.dispatchEvent(new Event('input'));
    });

    // ---------- 画像（貼り付け・ドラッグ・ボタンでアップロードして埋め込む） ----------
    const MAX_IMG_SIDE = 1920;          // これより大きい画像は縮小する
    const IMG_SOFT_LIMIT = 3_000_000;   // これより大きい画像は圧縮する
    const IMG_HARD_LIMIT = 8_000_000;   // サーバー側の上限

    const imgSrc = name => ep + '?action=image&name=' + encodeURIComponent(name);
    // 本文には data-img="<ファイル名>" だけを保存し、表示のたびに src を付ける
    function hydrateImages(root) {
      root.querySelectorAll('img[data-img]').forEach(i => {
        const u = imgSrc(i.dataset.img);
        if (i.getAttribute('src') !== u) i.setAttribute('src', u);
        applyImg(i);
        i.loading = 'lazy';
        if (!i.alt) i.alt = '画像';
      });
    }

    const blobToB64 = blob => new Promise((res, rej) => {
      const r = new FileReader();
      r.onload = () => res(String(r.result).split(',')[1] || '');
      r.onerror = () => rej(r.error);
      r.readAsDataURL(blob);
    });
    const canvasBlob = (cv, type, q) => new Promise(res => cv.toBlob(res, type, q));

    // 大きい画像は縮小・圧縮してからアップロードする（GIF はアニメーションを壊さないのでそのまま）
    async function prepareImage(file) {
      if (!/^image\/(png|jpeg|gif|webp)$/.test(file.type)) throw new Error('対応していない画像形式です（PNG / JPEG / GIF / WebP）');
      if (file.type === 'image/gif') return file;
      let bmp;
      try { bmp = await createImageBitmap(file); } catch (e) { return file; }
      const scale = Math.min(1, MAX_IMG_SIDE / Math.max(bmp.width, bmp.height));
      if (scale === 1 && file.size <= IMG_SOFT_LIMIT) { if (bmp.close) bmp.close(); return file; }
      const cv = document.createElement('canvas');
      cv.width = Math.max(1, Math.round(bmp.width * scale));
      cv.height = Math.max(1, Math.round(bmp.height * scale));
      cv.getContext('2d').drawImage(bmp, 0, 0, cv.width, cv.height);
      if (bmp.close) bmp.close();
      if (file.type === 'image/png') {
        const png = await canvasBlob(cv, 'image/png');
        if (png && png.size <= IMG_SOFT_LIMIT) return png;
      }
      // JPEG にする（透明な部分は白）
      const c2 = document.createElement('canvas');
      c2.width = cv.width; c2.height = cv.height;
      const x2 = c2.getContext('2d');
      x2.fillStyle = '#fff';
      x2.fillRect(0, 0, c2.width, c2.height);
      x2.drawImage(cv, 0, 0);
      const jpg = await canvasBlob(c2, 'image/jpeg', 0.85);
      return jpg && jpg.size < file.size ? jpg : file;
    }

    async function uploadImage(file) {
      const blob = await prepareImage(file);
      if (blob.size > IMG_HARD_LIMIT) throw new Error('画像が大きすぎます（8MBまで）');
      const r = await fetch(ep + '?action=upload', {
        method: 'POST',
        body: new URLSearchParams({ data64: await blobToB64(blob) }),
      });
      const j = await readJson(r);
      if (!r.ok || !j.ok) throw new Error(j.error || r.status);
      return j.name;
    }

    // range: 画像を入れる位置（貼り付け・ドロップの時点のカーソル位置）
    async function insertImages(files, range) {
      const imgs = files.filter(f => /^image\//.test(f.type));
      if (!imgs.length) return;
      const key = currentId;
      let rg = range;
      let ok = 0;
      msg('画像をアップロード中…');
      for (const f of imgs) {
        try {
          const name = await uploadImage(f);
          if (mode !== 'edit' || currentId !== key) {
            msg('アップロード中にページが切り替わったため、画像は挿入しませんでした', true);
            return;
          }
          editor.focus();
          const s = getSelection();
          if (rg && editor.contains(rg.startContainer)) { s.removeAllRanges(); s.addRange(rg); }
          document.execCommand('insertHTML', false, `<img data-img="${name}">`);
          if (s.rangeCount) rg = s.getRangeAt(0).cloneRange();
          ok++;
        } catch (e) {
          msg('画像のアップロードに失敗しました：' + e.message, true);
          return;
        }
      }
      hydrateImages(editor);
      editor.dispatchEvent(new Event('input'));
      msg(`${ok}枚の画像を挿入しました（保存すると確定します）`);
    }

    const imageFiles = dt => Array.from((dt && dt.files) || []).filter(f => f.type.startsWith('image/'));

    editor.addEventListener('paste', e => {
      if (mode !== 'edit') return;
      const files = imageFiles(e.clipboardData);
      // 文字も一緒に入っているとき（Word などからのコピー）は、通常の貼り付けにする
      if (!files.length || (e.clipboardData.getData('text/plain') || '').trim()) return;
      e.preventDefault();
      const s = getSelection();
      insertImages(files, s.rangeCount ? s.getRangeAt(0).cloneRange() : null);
    });
    editor.addEventListener('dragover', e => {
      if (imageFiles(e.dataTransfer).length || Array.from((e.dataTransfer && e.dataTransfer.items) || []).some(i => i.kind === 'file' && i.type.startsWith('image/'))) e.preventDefault();
    });
    editor.addEventListener('drop', e => {
      const files = imageFiles(e.dataTransfer);
      if (!files.length) return;
      e.preventDefault();   // ブラウザが画像を開いて、編集中のページから離れてしまうのを防ぐ
      if (mode !== 'edit') { msg('画像を追加するには、編集モードにしてください', true); return; }
      let rg = null;
      if (document.caretRangeFromPoint) rg = document.caretRangeFromPoint(e.clientX, e.clientY);
      else if (document.caretPositionFromPoint) {
        const cp = document.caretPositionFromPoint(e.clientX, e.clientY);
        if (cp) { rg = document.createRange(); rg.setStart(cp.offsetNode, cp.offset); rg.collapse(true); }
      }
      insertImages(files, rg);
    });

    let imgRange = null;
    $('imgBtn').addEventListener('mousedown', e => {
      e.preventDefault();
      const s = getSelection();
      imgRange = s.rangeCount && editor.contains(s.anchorNode) ? s.getRangeAt(0).cloneRange() : null;
      $('imgFile').click();
    });
    $('imgFile').addEventListener('change', e => {
      const files = Array.from(e.target.files || []);
      e.target.value = '';
      insertImages(files, imgRange);
    });
    // ---------- 画像：配置（左・中央・右）とサイズ変更（編集中）／クリックで拡大表示（閲覧中） ----------
    function applyImg(i) {
      const w = +i.dataset.w;
      if (w >= 16) i.style.width = w + 'px'; else i.style.removeProperty('width');
      if (!i.getAttribute('style')) i.removeAttribute('style');
    }
    const imgBar = document.createElement('div');
    imgBar.id = 'imgbar'; imgBar.hidden = true;
    imgBar.innerHTML = '<button data-al="left" title="左寄せ">⇤ 左</button><button data-al="center" title="中央寄せ">↔ 中央</button><button data-al="right" title="右寄せ">右 ⇥</button>'
      + '<span class="isep"></span><button data-w="160" title="小（幅160px）">小</button><button data-w="320" title="中（幅320px）">中</button>'
      + '<button data-w="640" title="大（幅640px）">大</button><button data-w="full" title="本文の幅いっぱい">全幅</button><button data-w="0" title="元の大きさに戻す">元</button>'
      + '<span class="isep"></span><label>幅 <input type="number" id="imgW" min="16" max="4000" step="10" aria-label="画像の幅（px）">px</label>';
    const imgHandle = document.createElement('div');
    imgHandle.id = 'imghandle'; imgHandle.hidden = true; imgHandle.title = 'ドラッグして大きさを変える';
    document.body.append(imgBar, imgHandle);
    let selImg = null;
    try { document.execCommand('enableObjectResizing', false, false); } catch (e) {}   // Firefox標準のリサイズ枠は使わず、自前のものを使う
    const imgChanged = () => { editor.dispatchEvent(new Event('input', { bubbles: true })); placeImgUI(); };
    function placeImgUI() {
      if (!selImg || !selImg.isConnected || mode !== 'edit') { imgBar.hidden = imgHandle.hidden = true; return; }
      const r = selImg.getBoundingClientRect(), m = main.getBoundingClientRect();
      if (r.bottom < m.top + 20 || r.top > m.bottom - 20) { imgBar.hidden = imgHandle.hidden = true; return; }
      imgBar.hidden = imgHandle.hidden = false;
      const bh = imgBar.offsetHeight || 34;
      imgBar.style.top = Math.max(4, Math.min(innerHeight - bh - 4, r.top - bh - 6 < m.top ? r.bottom + 8 : r.top - bh - 6)) + 'px';
      imgBar.style.left = Math.max(4, Math.min(r.left, innerWidth - imgBar.offsetWidth - 4)) + 'px';
      imgHandle.style.left = (r.right - 9) + 'px'; imgHandle.style.top = (r.bottom - 9) + 'px';
      const cur = selImg.dataset.al || '';
      imgBar.querySelectorAll('[data-al]').forEach(b => b.classList.toggle('on', b.dataset.al === cur));
      const wi = $('imgW'); if (document.activeElement !== wi) wi.value = Math.round(r.width);
    }
    function selectImg(i) {
      if (selImg) selImg.classList.remove('img-sel');
      selImg = i || null;
      if (selImg) selImg.classList.add('img-sel');
      placeImgUI();
    }
    imgBar.addEventListener('mousedown', e => { if (e.target.tagName !== 'INPUT') e.preventDefault(); });
    imgBar.addEventListener('click', e => {
      const b = e.target.closest('button'); if (!b || !selImg) return;
      if (b.dataset.al) {
        if (selImg.dataset.al === b.dataset.al) delete selImg.dataset.al; else selImg.dataset.al = b.dataset.al;   // もう一度押すと配置を解除（文中に戻る）
      } else if (b.dataset.w !== undefined) {
        const v = b.dataset.w === 'full' ? Math.floor(editor.clientWidth - 72) : +b.dataset.w;
        if (v > 0) selImg.dataset.w = String(v); else delete selImg.dataset.w;
        applyImg(selImg);
      }
      imgChanged();
    });
    $('imgW').addEventListener('change', e => {
      if (!selImg) return;
      const v = Math.max(16, Math.min(4000, Math.round(+e.target.value || 0)));
      if (e.target.value === '' || !(+e.target.value > 0)) delete selImg.dataset.w; else selImg.dataset.w = String(v);
      applyImg(selImg); imgChanged();
    });
    imgHandle.addEventListener('pointerdown', e => {
      if (!selImg) return;
      e.preventDefault(); imgHandle.setPointerCapture(e.pointerId);
      const x0 = e.clientX, w0 = selImg.getBoundingClientRect().width, maxW = Math.max(60, editor.clientWidth);
      const mv = ev => {
        const w = Math.max(24, Math.min(maxW, Math.round(w0 + (ev.clientX - x0))));
        selImg.dataset.w = String(w); applyImg(selImg); placeImgUI();
      };
      const up = () => { imgHandle.removeEventListener('pointermove', mv); imgHandle.removeEventListener('pointerup', up); imgHandle.removeEventListener('pointercancel', up); imgChanged(); };
      imgHandle.addEventListener('pointermove', mv); imgHandle.addEventListener('pointerup', up); imgHandle.addEventListener('pointercancel', up);
    });
    document.addEventListener('click', e => {
      if (mode !== 'edit') return;
      const img = e.target.closest && e.target.closest('#editor img[data-img]');
      if (img) { selectImg(img); return; }
      if (!imgBar.contains(e.target) && e.target !== imgHandle) selectImg(null);
    });
    main.addEventListener('scroll', placeImgUI, { passive: true });
    window.addEventListener('resize', placeImgUI);

    // 閲覧モードで画像をクリックすると、モーダルで拡大表示（小さい画像は大きく、大きい画像は画面に収めて）
    let lightbox = null;
    function closeLightbox() { if (lightbox) { lightbox.remove(); lightbox = null; } }
    function openLightbox(name) {
      closeLightbox();
      const src = imgSrc(name);
      lightbox = document.createElement('div');
      lightbox.id = 'lightbox'; lightbox.setAttribute('role', 'dialog'); lightbox.setAttribute('aria-label', '画像の拡大表示');
      const im = document.createElement('img'); im.alt = '拡大画像'; im.src = src;
      const bar = document.createElement('div'); bar.className = 'lbbar';
      const info = document.createElement('span');
      const a = document.createElement('a'); a.href = src; a.target = '_blank'; a.rel = 'noopener'; a.textContent = '元の画像を新しいタブで開く';
      a.addEventListener('click', e => e.stopPropagation());
      bar.append(info, a);
      const x = document.createElement('button'); x.className = 'lbx'; x.type = 'button'; x.textContent = '✕'; x.setAttribute('aria-label', '閉じる');
      lightbox.append(im, bar, x);
      im.onload = () => {
        const nw = im.naturalWidth, nh = im.naturalHeight; if (!nw || !nh) return;
        const sc = Math.min(innerWidth * 0.92 / nw, innerHeight * 0.84 / nh, 4);   // 小さい画像は最大4倍まで拡大
        im.style.width = Math.round(nw * sc) + 'px'; im.style.height = Math.round(nh * sc) + 'px';
        info.textContent = `${nw}×${nh}px` + (sc > 1.01 ? `（${Math.round(sc * 100)}%に拡大）` : sc < 0.99 ? `（${Math.round(sc * 100)}%に縮小）` : '');
      };
      lightbox.addEventListener('click', closeLightbox);
      document.body.append(lightbox);
      x.focus();
    }
    document.addEventListener('keydown', e => { if (e.key === 'Escape' && lightbox) { e.preventDefault(); closeLightbox(); } });
    editor.addEventListener('click', e => {
      const img = e.target.closest && e.target.closest('img[data-img]');
      if (img && mode === 'view') openLightbox(img.dataset.img);
    });

    // ---------- 埋め込み部品（子ページ一覧・目次） ----------
    // 保存されるのは目印の空 div（papyru-children / papyru-children-all / papyru-toc / papyru-toc-2 / papyru-toc-1）だけ。
    // 中身は、表示のたびに現在のページから作る。
    const WIDGET_SEL = '.papyru-children, .papyru-children-all, .papyru-toc, .papyru-toc-2, .papyru-toc-1, .papyru-search, .papyru-db, .papyru-board, .papyru-tkproj, .papyru-map, .papyru-video';
    const widgetClass = w => Array.from(w.classList).find(c => /^papyru-/.test(c)) || '';
    const isToc = w => /^papyru-toc/.test(widgetClass(w));
    const tocMax = w => ({ 'papyru-toc': 3, 'papyru-toc-2': 2, 'papyru-toc-1': 1 })[widgetClass(w)] || 3;

    // 目次の対象になる見出し（本文中の h1〜h3。空の見出しは除く）
    function headingList(max) {
      return Array.from(editor.querySelectorAll('h1,h2,h3')).filter(h =>
        +h.tagName[1] <= max && !h.closest(WIDGET_SEL) && h.textContent.trim());
    }

    function selectEl(cls, title, options, current) {
      const sel = document.createElement('select');
      sel.className = cls;
      sel.title = title;
      options.forEach(([v, label]) => {
        const o = document.createElement('option');
        o.value = v; o.textContent = label; o.selected = v === current;
        sel.append(o);
      });
      return sel;
    }

    // ---------- DB表（dbアプリのテーブルを、登録済みのクエリで表示） ----------
    // SQL は、サーバー上の queries.txt に「名前付きクエリ」として書いておく。ブラウザからは SQL を一切送らない。
    // 本文に保存されるのは、クエリの名前だけ。結果は、サーバー（CGI）がページの表示・保存のたびに、
    // db のデータを直接読んで作り、応答（dbtables）に載せて返す。
    const dbApi = DB_BASE;   // 「dbで開く」リンク用
    let dbTables = {};                      // クエリ名 → 結果 {ok, columns, rows, total, table} / {ok:false, error}
    let dbQueries = {};                     // クエリ名 → SQL（編集中に、選んだクエリの内容を見せるため）
    function dbEl(cls, text) { const e = document.createElement('div'); e.className = cls; if (text != null) e.textContent = text; return e; }
    function dbResult(d) {
      const box = document.createElement('div');
      if (!d.columns.length || !d.rows.length) {
        box.append(dbEl('pcdb-note', '（該当するデータがありません）'));
      } else {
        const wrap = dbEl('pcdb-wrap'), tbl = dbEl('pcdb');
        const head = dbEl('pcdb-r pcdb-h');
        d.columns.forEach(c => head.append(dbEl('pcdb-c', c.label)));
        tbl.append(head);
        d.rows.forEach(r => {
          const row = dbEl('pcdb-r');
          d.columns.forEach((c, i) => {
            const v = r.v[i];
            const cell = dbEl('pcdb-c' + (c.type === 'number' ? ' num' : c.type === 'bool' ? ' bool' : ''));
            cell.textContent = v === true ? '✓' : v == null || v === false ? '' : String(v);
            row.append(cell);
          });
          tbl.append(row);
        });
        wrap.append(tbl);
        box.append(wrap);
      }
      const foot = dbEl('pcdb-foot', d.rows.length < d.total ? `${d.total} 件中 ${d.rows.length} 件を表示` : `${d.total} 件`);
      const open = document.createElement('button');
      open.type = 'button'; open.className = 'pcdb-open';
      open.textContent = 'dbで開く';
      const t = d.table;
      open.addEventListener('click', () => window.open(dbApi + '?s=' + encodeURIComponent(t.schema) + '&o=' + encodeURIComponent(t.objects), '_blank', 'noopener'));
      foot.append(open);
      box.append(foot);
      return box;
    }
    // ---------- ホワイトボードの埋め込み（boardアプリのボードを、表示専用のSVGとして描く） ----------
    // 描画のしくみは board アプリと同じ（図形・コネクタ・折り返し）。保存されるのは data-bid（ボードID）だけ。
    const BoardRender = (() => {
      const NS = 'http://www.w3.org/2000/svg';
      const FONT = '"Hiragino Sans","Noto Sans JP","Yu Gothic",sans-serif';
      const DEF_STROKE = '#3b4252';
      let seq = 0, MA = 'bw-arrow', MS = 'bw-shadow';
      const mk = (tag, attrs, parent) => {
        const el = document.createElementNS(NS, tag);
        for (const k in (attrs || {})) el.setAttribute(k, attrs[k]);
        if (parent) parent.appendChild(el);
        return el;
      };
      const mctx = document.createElement('canvas').getContext('2d');
      const wrapCache = new Map();
      function wrapText(text, maxW, fs, bold) {
        const key = fs + '|' + (bold ? 1 : 0) + '|' + Math.round(maxW) + '|' + text;
        if (wrapCache.has(key)) return wrapCache.get(key);
        mctx.font = `${bold ? 'bold ' : ''}${fs}px ${FONT}`;
        const width = t => mctx.measureText(t).width;
        const out = [];
        for (const para of String(text).split('\n')) {
          if (para === '') { out.push(''); continue; }
          const toks = para.match(/[A-Za-z0-9_'’.,:;!?()\-\/@#%&+=<>]+|\s+|[\s\S]/gu) || [];
          let line = '';
          const pushLong = t => { for (const ch of t) { if (line && width(line + ch) > maxW) { out.push(line); line = ''; } line += ch; } };
          for (const t of toks) {
            if (/^\s+$/.test(t)) { if (line) line += ' '; continue; }
            if (!line || width(line + t) <= maxW) { if (!line && width(t) > maxW) pushLong(t); else line += t; }
            else { out.push(line.trimEnd()); line = ''; if (width(t) > maxW) pushLong(t); else line = t; }
          }
          out.push(line.trimEnd());
        }
        if (wrapCache.size > 3000) wrapCache.clear();
        wrapCache.set(key, out);
        return out;
      }
      function textBox(s) {
        const { w, h } = s;
        switch (s.type) {
          case 'frame':         return { cx: 12, top: 10, maxW: w - 24, anchor: 'start' };
          case 'diamond':       return { cx: w / 2, cy: h / 2, maxW: w * 0.56 };
          case 'ellipse':       return { cx: w / 2, cy: h / 2, maxW: w * 0.76 };
          case 'parallelogram': return { cx: w / 2, cy: h / 2, maxW: w * 0.68 };
          case 'terminator':    return { cx: w / 2, cy: h / 2, maxW: w - Math.min(h * 0.8, w * 0.4) };
          case 'document':      return { cx: w / 2, cy: (h - 10) / 2, maxW: w - 16 };
          case 'db':            return { cx: w / 2, cy: h / 2 + Math.min(14, h / 6) / 2, maxW: w - 16 };
          default:              return { cx: w / 2, cy: h / 2, maxW: w - 16 };
        }
      }
      const lineH = fs => fs * 1.35;
      const textLines = s => wrapText(s.text || '', Math.max(10, textBox(s).maxW), s.fs || 14, s.type === 'frame');
      function bodyEl(s, sw = 2) {
        const { w, h } = s;
        const fill = s.fill || 'none', stroke = s.stroke || DEF_STROKE;
        const a = { fill, stroke, 'stroke-width': sw, 'stroke-linejoin': 'round' };
        switch (s.type) {
          case 'rect':  return mk('rect', { x: 0, y: 0, width: w, height: h, rx: 2, ...a });
          case 'round': return mk('rect', { x: 0, y: 0, width: w, height: h, rx: Math.min(14, h / 3), ...a });
          case 'terminator': return mk('rect', { x: 0, y: 0, width: w, height: h, rx: h / 2, ...a });
          case 'ellipse': return mk('ellipse', { cx: w / 2, cy: h / 2, rx: w / 2, ry: h / 2, ...a });
          case 'diamond': return mk('polygon', { points: `${w / 2},0 ${w},${h / 2} ${w / 2},${h} 0,${h / 2}`, ...a });
          case 'parallelogram': { const k = Math.min(w * 0.2, 30); return mk('polygon', { points: `${k},0 ${w},0 ${w - k},${h} 0,${h}`, ...a }); }
          case 'document': return mk('path', { d: `M0,0 H${w} V${h - 10} Q${w * 0.75},${h - 22} ${w / 2},${h - 10} T0,${h - 10} Z`, ...a });
          case 'db': {
            const ry = Math.min(14, h / 6), g = mk('g');
            mk('path', { d: `M0,${ry} A${w / 2},${ry} 0 0 1 ${w},${ry} V${h - ry} A${w / 2},${ry} 0 0 1 0,${h - ry} Z`, ...a }, g);
            mk('path', { d: `M0,${ry} A${w / 2},${ry} 0 0 0 ${w},${ry}`, fill: 'none', stroke, 'stroke-width': sw }, g);
            return g;
          }
          case 'note': return mk('rect', { x: 0, y: 0, width: w, height: h, rx: 2, ...a, filter: `url(#${MS})` });
          case 'frame': return mk('rect', { x: 0, y: 0, width: w, height: h, rx: 6, fill, stroke, 'stroke-width': 1.5 * sw / 2, 'stroke-dasharray': '8 5' });
          default: return mk('rect', { x: 0, y: 0, width: w, height: h, fill: 'transparent', stroke: 'none' });
        }
      }
      function shapeEl(s) {
        const g = mk('g', { transform: `translate(${s.x} ${s.y})` });
        g.appendChild(bodyEl(s));
        if (s.text) {
          const tb = textBox(s), fs = s.fs || 14, lh = lineH(fs), lines = textLines(s);
          const t = mk('text', { 'font-size': fs, 'font-family': FONT, fill: '#222', 'text-anchor': tb.anchor || 'middle' }, g);
          if (s.type === 'frame') t.setAttribute('font-weight', 'bold');
          lines.forEach((ln, i) => {
            const y = tb.top !== undefined ? tb.top + fs * 0.95 + i * lh : tb.cy + (i - (lines.length - 1) / 2) * lh + fs * 0.35;
            const sp = mk('tspan', { x: tb.cx, y }, t);
            sp.textContent = ln === '' ? '\u00a0' : ln;
          });
        }
        return g;
      }
      const ST = 24;
      function anchor(s, side) {
        switch (side) {
          case 't': return { p: { x: s.x + s.w / 2, y: s.y }, d: { x: 0, y: -1 } };
          case 'b': return { p: { x: s.x + s.w / 2, y: s.y + s.h }, d: { x: 0, y: 1 } };
          case 'l': return { p: { x: s.x, y: s.y + s.h / 2 }, d: { x: -1, y: 0 } };
          default:  return { p: { x: s.x + s.w, y: s.y + s.h / 2 }, d: { x: 1, y: 0 } };
        }
      }
      function autoSides(a, b) {
        const dx = (b.x + b.w / 2) - (a.x + a.w / 2), dy = (b.y + b.h / 2) - (a.y + a.h / 2);
        if (Math.abs(dx) / (a.w / 2 + b.w / 2) > Math.abs(dy) / (a.h / 2 + b.h / 2)) return dx >= 0 ? ['r', 'l'] : ['l', 'r'];
        return dy >= 0 ? ['b', 't'] : ['t', 'b'];
      }
      const swapXY = p => ({ x: p.y, y: p.x });
      function elbowH(p, q, a, b) {
        if (a === b) { const xm = a > 0 ? Math.max(p.x, q.x) + ST : Math.min(p.x, q.x) - ST; return [p, { x: xm, y: p.y }, { x: xm, y: q.y }, q]; }
        if (a * (q.x - p.x) > 0) { const mx = (p.x + q.x) / 2; return [p, { x: mx, y: p.y }, { x: mx, y: q.y }, q]; }
        const my = (p.y + q.y) / 2 + (Math.abs(p.y - q.y) < 1 ? ST * 2 : 0);
        const s1 = { x: p.x + a * ST, y: p.y }, s2 = { x: q.x + b * ST, y: q.y };
        return [p, s1, { x: s1.x, y: my }, { x: s2.x, y: my }, s2, q];
      }
      function routePts(l, map) {
        const A = map.get(l.from), B = map.get(l.to);
        if (!A || !B) return null;
        const auto = autoSides(A, B);
        const sa = l.fSide && l.fSide !== 'a' ? l.fSide : auto[0];
        const sb = l.tSide && l.tSide !== 'a' ? l.tSide : auto[1];
        const P = anchor(A, sa), Q = anchor(B, sb);
        const p = P.p, q = Q.p, d1 = P.d, d2 = Q.d;
        if (l.style === 'straight') return [p, q];
        const h1 = d1.x !== 0, h2 = d2.x !== 0;
        let pts;
        if (h1 && h2) pts = elbowH(p, q, d1.x, d2.x);
        else if (!h1 && !h2) pts = elbowH(swapXY(p), swapXY(q), d1.y, d2.y).map(swapXY);
        else if (h1 && !h2) {
          if (d1.x * (q.x - p.x) > 0 && d2.y * (p.y - q.y) > 0) pts = [p, { x: q.x, y: p.y }, q];
          else { const s1 = { x: p.x + d1.x * ST, y: p.y }, s2 = { x: q.x, y: q.y + d2.y * ST }; pts = [p, s1, { x: s1.x, y: s2.y }, s2, q]; }
        } else {
          if (d1.y * (q.y - p.y) > 0 && d2.x * (p.x - q.x) > 0) pts = [p, { x: p.x, y: q.y }, q];
          else { const s1 = { x: p.x, y: p.y + d1.y * ST }, s2 = { x: q.x + d2.x * ST, y: q.y }; pts = [p, s1, { x: s2.x, y: s1.y }, s2, q]; }
        }
        return pts.filter((pt, i) => i === 0 || Math.abs(pt.x - pts[i - 1].x) > 0.01 || Math.abs(pt.y - pts[i - 1].y) > 0.01);
      }
      function pathD(pts, r = 8) {
        if (!pts || pts.length < 2) return '';
        let d = `M${pts[0].x},${pts[0].y}`;
        for (let i = 1; i < pts.length - 1; i++) {
          const a = pts[i - 1], b = pts[i], c = pts[i + 1];
          const l1 = Math.hypot(b.x - a.x, b.y - a.y), l2 = Math.hypot(c.x - b.x, c.y - b.y);
          const rr = Math.min(r, l1 / 2, l2 / 2);
          if (rr < 1) { d += ` L${b.x},${b.y}`; continue; }
          d += ` L${b.x - (b.x - a.x) / l1 * rr},${b.y - (b.y - a.y) / l1 * rr} Q${b.x},${b.y} ${b.x + (c.x - b.x) / l2 * rr},${b.y + (c.y - b.y) / l2 * rr}`;
        }
        const z = pts[pts.length - 1];
        return d + ` L${z.x},${z.y}`;
      }
      function midpoint(pts) {
        let total = 0;
        for (let i = 1; i < pts.length; i++) total += Math.hypot(pts[i].x - pts[i - 1].x, pts[i].y - pts[i - 1].y);
        let half = total / 2;
        for (let i = 1; i < pts.length; i++) {
          const seg = Math.hypot(pts[i].x - pts[i - 1].x, pts[i].y - pts[i - 1].y);
          if (half <= seg && seg > 0) { const t = half / seg; return { x: pts[i - 1].x + (pts[i].x - pts[i - 1].x) * t, y: pts[i - 1].y + (pts[i].y - pts[i - 1].y) * t }; }
          half -= seg;
        }
        return pts[0];
      }
      function linkEl(l, map) {
        const pts = routePts(l, map);
        if (!pts) return null;
        const g = mk('g');
        const p = mk('path', { d: pathD(pts), fill: 'none', stroke: '#444', 'stroke-width': 2, 'stroke-linejoin': 'round' }, g);
        if (l.dash) p.setAttribute('stroke-dasharray', '7 5');
        if (l.arrow !== false) p.setAttribute('marker-end', `url(#${MA})`);
        if (l.label) {
          const m = midpoint(pts);
          mctx.font = `13px ${FONT}`;
          const lines = String(l.label).split('\n');
          const wd = Math.max(...lines.map(t => mctx.measureText(t).width)) + 12, ht = lines.length * 17 + 4;
          mk('rect', { x: m.x - wd / 2, y: m.y - ht / 2, width: wd, height: ht, rx: 4, fill: '#fff', stroke: '#d5d9e0', 'stroke-width': 1 }, g);
          const t = mk('text', { 'font-size': 13, 'font-family': FONT, 'text-anchor': 'middle', fill: '#333' }, g);
          lines.forEach((ln, i) => { const sp = mk('tspan', { x: m.x, y: m.y - ht / 2 + 2 + 13 + i * 17 }, t); sp.textContent = ln; });
        }
        return g;
      }
      function bboxOf(S, L) {
        if (!S.length) return null;
        let x1 = Infinity, y1 = Infinity, x2 = -Infinity, y2 = -Infinity;
        for (const s of S) { x1 = Math.min(x1, s.x); y1 = Math.min(y1, s.y); x2 = Math.max(x2, s.x + s.w); y2 = Math.max(y2, s.y + s.h); }
        const map = new Map(S.map(s => [s.id, s]));
        for (const l of L) for (const p of (routePts(l, map) || [])) { x1 = Math.min(x1, p.x); y1 = Math.min(y1, p.y); x2 = Math.max(x2, p.x); y2 = Math.max(y2, p.y); }
        return { x: x1, y: y1, w: Math.max(1, x2 - x1), h: Math.max(1, y2 - y1) };
      }
      // ボード（{shapes, links}）から、表示専用のSVG要素を作る
      function build(board, pad = 24) {
        const clean = v => Array.isArray(v) ? v.filter(o => o && typeof o === 'object') : [];
        const S = clean(board && board.shapes).filter(s => [s.x, s.y, s.w, s.h].every(Number.isFinite));
        const L = clean(board && board.links);
        const n = ++seq; MA = 'bw-arrow' + n; MS = 'bw-shadow' + n;
        const b = bboxOf(S, L) || { x: 0, y: 0, w: 400, h: 120 };
        const x = b.x - pad, y = b.y - pad, w = b.w + pad * 2, h = b.h + pad * 2;
        const root = document.createElementNS(NS, 'svg');
        root.setAttribute('xmlns', NS);
        root.setAttribute('viewBox', `${x} ${y} ${w} ${h}`);
        root.setAttribute('width', Math.ceil(w));
        root.setAttribute('role', 'img');
        const defs = mk('defs', {}, root);
        const mkr = mk('marker', { id: MA, viewBox: '0 0 10 10', refX: 9, refY: 5, markerWidth: 6.5, markerHeight: 6.5, orient: 'auto' }, defs);
        mk('path', { d: 'M0,0 L10,5 L0,10 z', fill: '#444' }, mkr);
        const fl = mk('filter', { id: MS, x: '-10%', y: '-10%', width: '125%', height: '130%' }, defs);
        mk('feDropShadow', { dx: 2, dy: 3, stdDeviation: 2.5, 'flood-color': '#000', 'flood-opacity': '.22' }, fl);
        mk('rect', { x, y, width: w, height: h, fill: '#ffffff' }, root);
        const fr = mk('g', {}, root), lk = mk('g', {}, root), sh = mk('g', {}, root);
        const map = new Map(S.map(s => [s.id, s]));
        for (const s of S) (s.type === 'frame' ? fr : sh).appendChild(shapeEl(s));
        for (const l of L) { const el = linkEl(l, map); if (el) lk.appendChild(el); }
        return { svg: root, empty: !S.length };
      }
      return { build };
    })();

    const boardApi = BOARD_BASE;
    const boardHref = id => boardApi + '?id=' + encodeURIComponent(id);
    let boardList = null, boardListAt = 0;
    const boardCache = new Map();   // id → {at, j}
    async function boardFetch(query) {
      const r = await fetch(boardApi + query, { credentials: 'same-origin', cache: 'no-store' });
      if (r.status === 401) throw new Error('login');
      let j; try { j = await r.json(); } catch (_) { throw new Error('ボードアプリの応答が不正です（HTTP ' + r.status + '）'); }
      if (!r.ok || j.ok === false) throw new Error(j.error || r.status);
      return j;
    }
    async function fetchBoards(force) {
      if (!force && boardList && Date.now() - boardListAt < 30000) return boardList;
      const j = await boardFetch('?action=list');
      boardList = Array.isArray(j) ? j : [];
      boardListAt = Date.now();
      return boardList;
    }
    async function fetchBoard(id, force) {
      const c = boardCache.get(id);
      if (!force && c && Date.now() - c.at < 30000) return c.j;
      const j = await boardFetch('?action=load&id=' + encodeURIComponent(id));
      boardCache.set(id, { at: Date.now(), j });
      return j;
    }
    function boardNote(text, cls, withLogin) {
      const d = dbEl(cls || 'pcb-note', text);
      if (withLogin) { d.append(' '); const a = document.createElement('a'); a.href = BOARD_BASE; a.target = '_blank'; a.rel = 'noopener'; a.textContent = 'ホワイトボードを開いてログイン'; d.append(a); }
      return d;
    }
    function renderBoardWidget(w) {
      if (w.dataset.bInit) return;   // 作り直さない（入力のたびに呼ばれるため）
      w.dataset.bInit = '1';
      w.contentEditable = 'false';
      w.replaceChildren();
      const head = dbEl('pc-head'), ctl = dbEl('pc-ctl');
      const open = document.createElement('a');
      open.className = 'pcb-open'; open.target = '_blank'; open.rel = 'noopener'; open.textContent = '↗ ボードを開く'; open.hidden = true;
      const refresh = document.createElement('button');
      refresh.type = 'button'; refresh.textContent = '↻ 更新'; refresh.title = '最新のボードを取り直す';
      const del = document.createElement('button');
      del.type = 'button'; del.className = 'pc-del edit-only'; del.textContent = '✕ 削除'; del.title = 'これを本文から取り除く';
      const zoomBox = document.createElement('span'); zoomBox.className = 'pcb-zoom'; zoomBox.hidden = true;
      const zb = (t, tip) => { const b = document.createElement('button'); b.type = 'button'; b.textContent = t; b.title = tip; return b; };
      const zOut = zb('－', '縮小'), zIn = zb('＋', '拡大'), zFit = zb('全体', 'ページの幅に合わせて表示');
      const pct = document.createElement('span'); pct.className = 'pcb-pct'; pct.title = '現在の倍率';
      zoomBox.append(zOut, pct, zIn, zFit);
      ctl.append(zoomBox, open, refresh, del);
      const title = document.createElement('span');
      title.textContent = 'ホワイトボード';
      head.append(title, ctl);
      const sel = document.createElement('select');
      sel.className = 'pc-bsel edit-only';
      const out = dbEl('pcb-out');
      w.append(head, sel, out);
      const fillOptions = async force => {
        const cur = w.dataset.bid || '';
        let names = [];
        try { names = (await fetchBoards(force)).slice().sort((a, b) => a.title.localeCompare(b.title, 'ja', { numeric: true })); } catch (e) { /* 一覧が取れなくても、表示は続ける */ }
        const opts = names.map(b => new Option(b.title, b.id));
        if (cur && !names.some(b => b.id === cur)) opts.push(new Option(cur + '（見つかりません）', cur));
        sel.replaceChildren(new Option('（ボードを選択）', ''), ...opts);
        sel.value = cur;
      };
      const show = async force => {
        const id = w.dataset.bid || '';
        open.hidden = !id; if (id) open.href = boardHref(id);
        if (!id) { out.replaceChildren(boardNote('（ボードが未選択です。編集モードで選んでください）')); return; }
        out.replaceChildren(boardNote('読み込み中…'));
        try {
          const j = await fetchBoard(id, force);
          if (w.dataset.bid !== id) return;   // 読み込み中に選び直された
          title.textContent = 'ホワイトボード：' + (j.title || id);
          w.dataset.title = j.title || '';
          const { svg, empty } = BoardRender.build(j.board);
          svg.setAttribute('aria-label', j.title || 'ホワイトボード');
          svg.addEventListener('click', () => { if (mode === 'view') window.open(boardHref(id), '_blank', 'noopener'); });
          svg.setAttribute('data-tip', 'クリックでボードを開く');
          out.replaceChildren(empty ? boardNote('（このボードには図形がありません）') : svg);
          zoomBox.hidden = empty;
          if (!empty) { curSvg = svg; natW = +svg.getAttribute('width') || 400; applyZoom(); }
          else curSvg = null;
        } catch (e) {
          if (e.message === 'login') out.replaceChildren(boardNote('ホワイトボードにログインしていません。', 'pcb-note', true));
          else if (e.message === 'not found') out.replaceChildren(boardNote('このボードは見つかりません（削除された可能性があります）。', 'pcb-err'));
          else out.replaceChildren(boardNote('ボードを取得できませんでした：' + e.message, 'pcb-err'));
        }
      };
      // 縮小・拡大：編集中に決めた倍率は保存され（data-bz）、閲覧中の変更はその場だけ。0＝ページの幅に合わせる
      let curSvg = null, natW = 400, zoom = 0;
      const eff = () => curSvg ? curSvg.getBoundingClientRect().width / natW : 1;
      function applyZoom() {
        if (!curSvg) return;
        zoom = +w.dataset.bz > 0 ? +w.dataset.bz / 100 : zoom;
        out.classList.toggle('zoomed', zoom > 0);
        if (zoom > 0) { curSvg.style.width = Math.round(natW * zoom) + 'px'; curSvg.style.cursor = 'inherit'; }
        else { curSvg.style.removeProperty('width'); curSvg.style.cursor = ''; }
        pct.textContent = Math.round((zoom > 0 ? zoom : eff()) * 100) + '%';
      }
      function setZoom(z) {   // z=0：全体表示
        zoom = z > 0 ? Math.max(0.1, Math.min(4, z)) : 0;
        if (mode === 'edit') { if (zoom > 0) w.dataset.bz = String(Math.round(zoom * 100)); else delete w.dataset.bz; editor.dispatchEvent(new Event('input')); }
        if (!curSvg) return;
        if (zoom > 0) { curSvg.style.width = Math.round(natW * zoom) + 'px'; out.classList.add('zoomed'); }
        else { curSvg.style.removeProperty('width'); out.classList.remove('zoomed'); }
        pct.textContent = Math.round((zoom > 0 ? zoom : eff()) * 100) + '%';
      }
      const step = f => setZoom(Math.round((zoom > 0 ? zoom : eff()) * f * 100) / 100);
      zIn.addEventListener('click', () => step(1.25));
      zOut.addEventListener('click', () => step(0.8));
      zFit.addEventListener('click', () => setZoom(0));
      out.addEventListener('wheel', e => {   // Ctrl（または⌘）＋ホイールで拡大縮小
        if (!(e.ctrlKey || e.metaKey) || !curSvg) return;
        e.preventDefault(); step(e.deltaY < 0 ? 1.1 : 1 / 1.1);
      }, { passive: false });
      let pan = null;
      out.addEventListener('pointerdown', e => {   // 拡大中は、ドラッグで見る位置を動かす
        if (e.button !== 0 || !out.classList.contains('zoomed')) return;
        pan = { x: e.clientX, y: e.clientY, l: out.scrollLeft, t: out.scrollTop, moved: false };
      });
      window.addEventListener('pointermove', e => {
        if (!pan) return;
        const dx = e.clientX - pan.x, dy = e.clientY - pan.y;
        if (!pan.moved && Math.hypot(dx, dy) < 4) return;
        pan.moved = true; out.classList.add('panning'); out.scrollLeft = pan.l - dx; out.scrollTop = pan.t - dy;
      });
      window.addEventListener('pointerup', () => { if (pan) { const m = pan.moved; pan = null; out.classList.remove('panning'); if (m) out._justPanned = true; setTimeout(() => { out._justPanned = false; }, 0); } });
      out.addEventListener('click', e => { if (out._justPanned) e.stopPropagation(); }, true);   // ドラッグ後は、ボードを開かない
      w._bShow = show;
      refresh.addEventListener('click', async () => { await fillOptions(true); await show(true); });
      sel.addEventListener('change', () => { w.dataset.bid = sel.value; editor.dispatchEvent(new Event('input')); show(); });
      fillOptions(false); show(false);
    }


    // ---------- チケットのプロジェクト（一覧・ボード・タイムライン） ----------
    let tkData = null, tkAt = 0;
    async function fetchTkData(force) {
      if (!force && tkData && Date.now() - tkAt < 30000) return tkData;
      const r = await fetch(ticketApi + '?action=list', { credentials: 'same-origin', cache: 'no-store' });
      if (r.status === 401) throw new Error('login');
      let j; try { j = await r.json(); } catch (_) { throw new Error('チケット管理の応答が不正です（HTTP ' + r.status + '）'); }
      if (!r.ok || j.ok === false) throw new Error(j.error || r.status);
      tkData = j; tkAt = Date.now();
      return j;
    }
    const TK_VIEWS = [['list', '一覧'], ['board', 'ボード'], ['timeline', 'タイムライン']];
    const TK_PRIO = { highest: ['▲▲', '#cd1317'], high: ['▲', '#e5493a'], medium: ['■', '#e97f33'], low: ['▼', '#2a8735'], lowest: ['▼▼', '#57a55a'] };
    function renderTkprojWidget(w) {
      if (w.dataset.tkInit) return;   // 作り直さない（入力のたびに呼ばれるため）
      w.dataset.tkInit = '1';
      w.contentEditable = 'false';
      w.replaceChildren();
      const mkb = (t, tip) => { const b = document.createElement('button'); b.type = 'button'; b.textContent = t; if (tip) b.title = tip; return b; };
      const head = dbEl('pc-head'), ctl = dbEl('pc-ctl');
      const title = document.createElement('span'); title.textContent = 'チケット';
      const sum = document.createElement('span'); sum.className = 'pct-sum';
      const views = document.createElement('span'); views.className = 'pct-views';
      const vb = {};
      TK_VIEWS.forEach(([k, label]) => { const b = mkb(label, label + 'で表示'); vb[k] = b; views.append(b); });
      const hideLab = document.createElement('label'); hideLab.className = 'pct-hide';
      const hideCb = document.createElement('input'); hideCb.type = 'checkbox';
      hideLab.append(hideCb, '完了を隠す');
      const open = document.createElement('a'); open.className = 'pcb-open'; open.target = '_blank'; open.rel = 'noopener'; open.textContent = '↗ 開く'; open.hidden = true;
      const refresh = mkb('↻ 更新', '最新のチケットを取り直す');
      const del = mkb('✕ 削除', 'これを本文から取り除く'); del.className = 'pc-del edit-only';
      ctl.append(views, hideLab, open, refresh, del);
      head.append(title, sum, ctl);
      const sel = document.createElement('select'); sel.className = 'pc-bsel edit-only';
      const out = dbEl('pct-out');
      w.append(head, sel, out);
      let view = TK_VIEWS.some(v => v[0] === w.dataset.tv) ? w.dataset.tv : 'list';
      let data = null;
      const note = (text, cls, withLogin) => {
        const d = dbEl('pct-note' + (cls ? ' ' + cls : ''), text);
        if (withLogin) { d.append(' '); const a = document.createElement('a'); a.href = TICKET_BASE; a.target = '_blank'; a.rel = 'noopener'; a.textContent = 'チケット管理を開いてログイン'; d.append(a); }
        return d;
      };
      const esc2 = t => String(t == null ? '' : t);
      const nameOf = e => e ? ((data && data.names && data.names[e]) || e.split('@')[0]) : '';
      const stLabel = k => TICKET_STATUS[k] || k;
      const stBadge = k => { const b = document.createElement('span'); b.className = 'pct-st'; b.dataset.st = k; b.textContent = stLabel(k); return b; };
      const prio = i => { const [ic, col] = TK_PRIO[i.priority] || ['', '#888']; const s = document.createElement('span'); s.className = 'pct-pr'; s.style.color = col; s.textContent = ic; s.title = '優先度：' + (i.priority || ''); return s; };
      const link = (i, cls) => { const a = document.createElement('a'); a.className = cls; a.href = ticketHref(i.id); a.target = '_blank'; a.rel = 'noopener'; a.textContent = i.title; return a; };
      const dateTxt = d => d ? d.slice(5).replace('-', '/') : '';
      const sorted = items => items.slice().sort((a, b) => (a.num || 0) - (b.num || 0));
      function vList(items) {
        const box = dbEl('pct-list');
        sorted(items).forEach(i => {
          const r = dbEl('pct-row' + (i.status === 'done' ? ' done' : ''));
          const id = document.createElement('span'); id.className = 'pct-id'; id.textContent = i.id;
          const meta = document.createElement('span'); meta.className = 'pct-meta';
          meta.textContent = [nameOf(i.assignee), i.due ? '期限 ' + dateTxt(i.due) : ''].filter(Boolean).join(' ・ ');
          r.append(id, prio(i), stBadge(i.status), link(i, 'pct-t'), meta);
          box.append(r);
        });
        return box;
      }
      function vBoard(items) {
        const box = dbEl('pct-board');
        Object.keys(TICKET_STATUS).forEach(st => {
          if (hideCb.checked && st === 'done') return;
          const list = sorted(items.filter(i => i.status === st));
          const col = dbEl('pct-col'), h = document.createElement('h4');
          const nm = document.createElement('span'); nm.textContent = stLabel(st); const cn = document.createElement('span'); cn.textContent = String(list.length);
          h.append(nm, cn);
          col.append(h);
          list.forEach(i => {
            const c = document.createElement('a'); c.className = 'pct-card'; c.href = ticketHref(i.id); c.target = '_blank'; c.rel = 'noopener';
            const top = dbEl('pct-meta'); const idt = document.createElement('span'); idt.textContent = i.id; top.append(idt, prio(i));
            const t = dbEl('pct-ct', i.title);
            const bt = dbEl('pct-meta'); const who = document.createElement('span'); who.textContent = nameOf(i.assignee); const du = document.createElement('span'); du.textContent = i.due ? '期限 ' + dateTxt(i.due) : '';
            bt.append(who, du);
            c.append(top, t, bt); col.append(c);
          });
          box.append(col);
        });
        if (hideCb.checked) box.style.gridTemplateColumns = 'repeat(3, minmax(0, 1fr))';
        return box;
      }
      const DAY = 86400000;
      const pd = s => { const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(s || ''); return m ? Date.UTC(+m[1], +m[2] - 1, +m[3]) : null; };
      function vTimeline(items) {
        const dated = sorted(items).map(i => ({ i, s: pd(i.start) != null ? pd(i.start) : pd(i.due), e: pd(i.due) != null ? pd(i.due) : pd(i.start) })).filter(x => x.s != null);
        const undated = items.length - dated.length;
        const wrap = document.createElement('div');
        if (!dated.length) { wrap.append(note('開始日・期限が入ったチケットがありません。')); return wrap; }
        const today = pd(new Date().toISOString().slice(0, 10));
        let min = Math.min(...dated.map(x => Math.min(x.s, x.e))), max = Math.max(...dated.map(x => Math.max(x.s, x.e)));
        min -= 2 * DAY; max += 3 * DAY;
        const span = max - min, pc = t => ((t - min) / span * 100);
        const sc = dbEl('pct-tl'), inner = dbEl('pct-tlin');
        const hd = dbEl('pct-tr hd'); hd.append(dbEl('pct-lb', '月'));
        const tk0 = dbEl('pct-tk');
        const d0 = new Date(min); let y = d0.getUTCFullYear(), m = d0.getUTCMonth() + 1;
        const lastStep = span / DAY > 200 ? 2 : 1;   // 長いときは2か月おきに
        let first = true;
        for (let n = 0; n < 120; n++) {
          const t = Date.UTC(y, m - 1, 1);
          if (t > max) break;
          if (t >= min && (n % lastStep === 0)) { const lb = dbEl('pct-mon', (m === 1 || first ? y + '年' : '') + m + '月'); first = false; lb.style.left = pc(t) + '%'; tk0.append(lb); }
          m++; if (m > 12) { m = 1; y++; }
        }
        hd.append(tk0); inner.append(hd);
        dated.forEach(({ i, s, e }) => {
          const r = dbEl('pct-tr');
          const lb = dbEl('pct-lb'); lb.title = i.id + ' ' + i.title; const a = link(i, 'pct-t'); a.textContent = i.id + ' ' + i.title; lb.append(a);
          const tk = dbEl('pct-tk');
          const bar = document.createElement('a'); bar.className = 'pct-bar'; bar.dataset.st = i.status; bar.href = ticketHref(i.id); bar.target = '_blank'; bar.rel = 'noopener';
          bar.style.left = pc(Math.min(s, e)) + '%'; bar.style.width = Math.max(0.8, (Math.abs(e - s) + DAY) / span * 100) + '%';
          bar.title = i.id + ' ' + i.title + '（' + stLabel(i.status) + '）' + (i.start || '') + ' 〜 ' + (i.due || '');
          tk.append(bar);
          if (today >= min && today <= max) { const td = dbEl('pct-today'); td.style.left = pc(today) + '%'; tk.append(td); }
          r.append(lb, tk); inner.append(r);
        });
        sc.append(inner); wrap.append(sc);
        if (undated) wrap.append(note('日付が未設定のチケット ' + undated + ' 件は、タイムラインに出ていません。'));
        return wrap;
      }
      const draw = () => {
        Object.keys(vb).forEach(k => vb[k].classList.toggle('on', k === view));
        hideLab.hidden = false;
        const key = w.dataset.tp || '';
        open.hidden = !key; if (key) open.href = ticketApi + '?p=' + encodeURIComponent(key);
        if (!key) { out.replaceChildren(note('（プロジェクトが未選択です。編集モードで選んでください）')); sum.textContent = ''; return; }
        if (!data) return;
        const pj = (data.projects || []).find(p => p.key === key);
        if (!pj) { out.replaceChildren(note('プロジェクト「' + key + '」は見つかりません（削除された可能性があります）。', 'err')); sum.textContent = ''; return; }
        title.textContent = 'チケット：' + key + ' ' + pj.name;
        w.dataset.title = pj.name;
        let items = (data.issues || []).filter(i => i.project === key);
        sum.textContent = '未完了 ' + pj.open + ' / 全 ' + pj.total + ' 件';
        if (hideCb.checked) items = items.filter(i => i.status !== 'done');
        if (!items.length) { out.replaceChildren(note(hideCb.checked ? '表示するチケットがありません（完了を隠しています）。' : 'このプロジェクトには、まだチケットがありません。')); return; }
        out.replaceChildren(view === 'board' ? vBoard(items) : view === 'timeline' ? vTimeline(items) : vList(items));
      };
      const fillOptions = () => {
        const cur = w.dataset.tp || '';
        const pjs = ((data && data.projects) || []).slice().sort((a, b) => a.key.localeCompare(b.key));
        const opts = pjs.map(p => new Option(p.key + ' ' + p.name, p.key));
        if (cur && !pjs.some(p => p.key === cur)) opts.push(new Option(cur + '（見つかりません）', cur));
        sel.replaceChildren(new Option('（プロジェクトを選択）', ''), ...opts);
        sel.value = cur;
      };
      const load = async force => {
        out.replaceChildren(note('読み込み中…'));
        try { data = await fetchTkData(force); fillOptions(); draw(); }
        catch (e) {
          if (e.message === 'login') out.replaceChildren(note('チケット管理にログインしていません。', '', true));
          else out.replaceChildren(note('チケットを取得できませんでした：' + e.message, 'err'));
        }
      };
      Object.keys(vb).forEach(k => vb[k].addEventListener('click', () => {
        view = k;
        if (mode === 'edit') { w.dataset.tv = k; editor.dispatchEvent(new Event('input')); }   // 編集中に決めた表示は保存。閲覧中の切り替えはその場だけ
        draw();
      }));
      hideCb.addEventListener('change', draw);
      sel.addEventListener('change', () => { w.dataset.tp = sel.value; editor.dispatchEvent(new Event('input')); draw(); });
      refresh.addEventListener('click', () => load(true));
      if (!w.dataset.tv) w.dataset.tv = view;
      draw(); load(false);
    }

    // すべての DB表を、いまの dbTables で描き直す
    function refreshDbWidgets() { editor.querySelectorAll('.papyru-db').forEach(w => { if (w._dbShow) w._dbShow(); }); }
    // 保存済みの内容で、結果だけを取り直す（編集中の本文は変えない）
    async function reloadDbTables() {
      if (!currentId) { msg('保存すると、SQLの結果が表示されます'); return; }
      try {
        const r = await fetch(ep + '?action=load&id=' + encodeURIComponent(currentId), { cache: 'no-store' });
        const j = await readJson(r);
        if (!r.ok || !j.ok) throw new Error(j.error || r.status);
        dbTables = j.dbtables || {};
        dbQueries = j.dbqueries || {};
        refreshDbWidgets();
      } catch (e) { msg('結果を取得できませんでした：' + e.message, true); }
    }
    function renderDbWidget(w) {
      if (w.dataset.dbInit) return;   // 作り直さない（入力のたびに呼ばれるため）
      w.dataset.dbInit = '1';
      w.contentEditable = 'false';
      w.replaceChildren();
      const head = dbEl('pc-head');
      const ctl = dbEl('pc-ctl');
      const refresh = document.createElement('button');
      refresh.type = 'button'; refresh.className = 'pcdb-refresh'; refresh.textContent = '↻ 更新'; refresh.title = '保存済みの内容で、最新のデータを取り直す';
      const del = document.createElement('button');
      del.type = 'button'; del.className = 'pc-del edit-only'; del.textContent = '✕ 削除'; del.title = 'これを本文から取り除く';
      ctl.append(refresh, del);
      const title = document.createElement('span');
      title.textContent = 'DB表';
      head.append(title, ctl);
      // 編集モード：登録済みのクエリから選ぶ（SQL は入力しない）
      const sel = document.createElement('select');
      sel.className = 'pc-dbsel edit-only';
      const sqlView = document.createElement('pre');
      sqlView.className = 'pc-sqlview edit-only';
      const out = dbEl('pcdb-out');
      w.append(head, sel, sqlView, out);
      const fillOptions = () => {
        const cur = w.dataset.dbq || '';
        const names = Object.keys(dbQueries).sort();
        if (cur && !names.includes(cur)) names.push(cur);   // 登録が消えたクエリも、選択肢に残す
        sel.replaceChildren(new Option('（クエリを選択）', ''), ...names.map(n => new Option(n, n)));
        sel.value = cur;
      };
      w._dbShow = () => {
        fillOptions();
        const name = w.dataset.dbq || '';
        sqlView.textContent = name && dbQueries[name] ? dbQueries[name] : (Object.keys(dbQueries).length ? '' : 'queries.txt に「[名前]」の行と SELECT 文を書くと、ここで選べます');
        sqlView.style.display = sqlView.textContent ? '' : 'none';
        const d = name ? dbTables[name] : null;
        if (!name) out.replaceChildren(dbEl('pcdb-note', '（クエリが未選択です。編集モードで選んでください）'));
        else if (!d) out.replaceChildren(dbEl('pcdb-note', '（保存すると、このクエリの結果が表示されます）'));
        else if (d.ok === false) out.replaceChildren(dbEl('pcdb-err', d.error || 'SQLを実行できませんでした'));
        else out.replaceChildren(dbResult(d));
      };
      refresh.addEventListener('click', reloadDbTables);
      sel.addEventListener('input', () => { w.dataset.dbq = sel.value; w._dbShow(); });
      w._dbShow();
    }

    // ---------- 地図（Leaflet + OpenStreetMap） ----------
    // 保存されるのは data-lat / data-lng（ピンの位置）/ data-z（倍率）/ data-mh（高さ）/ data-mk（ピンの名前）だけ。
    // Leaflet はこのサーバーの /shared/leaflet/ から読む（外部CDNは使わない）。タイルは OpenStreetMap。
    let leafletPromise = null;
    function loadLeaflet() {
      if (window.L) return Promise.resolve(window.L);
      if (leafletPromise) return leafletPromise;
      leafletPromise = new Promise((resolve, reject) => {
        const css = document.createElement('link');
        css.rel = 'stylesheet'; css.href = LEAFLET_BASE + 'leaflet.css';
        const js = document.createElement('script');
        js.src = LEAFLET_BASE + 'leaflet.js';
        js.onload = () => { window.L.Icon.Default.imagePath = LEAFLET_BASE + 'images/'; resolve(window.L); };
        js.onerror = () => { leafletPromise = null; reject(new Error('地図ライブラリを読み込めませんでした')); };
        document.head.append(css, js);
      });
      return leafletPromise;
    }
    const MAP_DEFAULT = { lat: 35.6812, lng: 139.7671, z: 15 };   // 東京駅
    function mapNum(v, min, max, def) { const n = parseFloat(v); return Number.isFinite(n) && n >= min && n <= max ? n : def; }
    function renderMapWidget(w) {
      if (w.dataset.mInit) return;   // 作り直さない（入力のたびに呼ばれるため）
      w.dataset.mInit = '1';
      w.contentEditable = 'false';
      w.replaceChildren();
      let lat = mapNum(w.dataset.lat, -90, 90, MAP_DEFAULT.lat), lng = mapNum(w.dataset.lng, -180, 180, MAP_DEFAULT.lng);
      let zoom = Math.round(mapNum(w.dataset.z, 1, 19, MAP_DEFAULT.z));
      const height = [240, 360, 520].includes(+w.dataset.mh) ? +w.dataset.mh : 360;
      const store = () => {
        w.dataset.lat = lat.toFixed(6); w.dataset.lng = lng.toFixed(6); w.dataset.z = String(zoom); w.dataset.mh = String(height);
        editor.dispatchEvent(new Event('input'));
      };
      const head = dbEl('pc-head'), ctl = dbEl('pc-ctl');
      const open = document.createElement('a');
      open.target = '_blank'; open.rel = 'noopener'; open.textContent = '↗ OpenStreetMap で開く';
      const del = document.createElement('button');
      del.type = 'button'; del.className = 'pc-del edit-only'; del.textContent = '✕ 削除'; del.title = 'これを本文から取り除く';
      ctl.append(open, del);
      const title = document.createElement('span'); title.textContent = '地図';
      head.append(title, ctl);

      const bar = dbEl('pcm-bar edit-only');
      const q = document.createElement('input'); q.type = 'text'; q.className = 'pcm-q'; q.placeholder = '場所名・住所、または 緯度,経度（例: 35.68,139.77）';
      const go = document.createElement('button'); go.type = 'button'; go.textContent = '検索';
      const mk = document.createElement('input'); mk.type = 'text'; mk.placeholder = 'ピンの名前（任意）'; mk.maxLength = 100; mk.style.flex = '0 1 180px';
      mk.value = w.dataset.mk || '';
      const hs = selectEl('', '地図の高さ', [['240', '高さ：小'], ['360', '高さ：中'], ['520', '高さ：大']], String(height));
      const st = document.createElement('span'); st.className = 'pcm-st';
      bar.append(q, go, mk, hs, st);

      const out = dbEl('pcm-map');
      out.style.height = height + 'px';
      w.append(head, bar, out);

      const link = () => { open.href = `https://www.openstreetmap.org/?mlat=${lat.toFixed(6)}&mlon=${lng.toFixed(6)}#map=${zoom}/${lat.toFixed(6)}/${lng.toFixed(6)}`; };
      link();

      let map = null, marker = null;
      const popup = () => {
        if (!marker) return;
        const t = (w.dataset.mk || '').trim();
        if (!t) { marker.unbindPopup(); return; }
        const d = document.createElement('div'); d.textContent = t;   // 文字列として入れる（HTMLとして解釈しない）
        marker.bindPopup(d);
      };
      const place = (la, ln, z) => {
        lat = la; lng = ln; if (z) zoom = z;
        if (marker) marker.setLatLng([lat, lng]);
        if (map) map.setView([lat, lng], zoom);
        link(); store();
      };
      loadLeaflet().then(L => {
        map = L.map(out, { scrollWheelZoom: false }).setView([lat, lng], zoom);
        const tiles = L.tileLayer('https://tile.openstreetmap.org/{z}/{x}/{y}.png', {
          maxZoom: 19,
          attribution: '&copy; <a href="https://www.openstreetmap.org/copyright" target="_blank" rel="noopener">OpenStreetMap</a> contributors'
        }).addTo(map);
        out._lmap = map; out._ltiles = tiles; out._lview = () => [lat, lng, zoom];   // PDF出力の前に、地図を印刷用の大きさに整えるために使う
        marker = L.marker([lat, lng]).addTo(map);
        popup();
        map.on('focus', () => map.scrollWheelZoom.enable());   // クリックして操作を始めたときだけホイールで拡大縮小（ページのスクロールを奪わない）
        map.on('blur', () => map.scrollWheelZoom.disable());
        map.on('click', e => { if (mode === 'edit') place(e.latlng.lat, e.latlng.lng); });
        map.on('zoomend', () => { if (mode === 'edit' && map.getZoom() !== zoom) { zoom = map.getZoom(); link(); store(); } });
      }).catch(err => { out.replaceChildren(dbEl('pcm-note', err.message)); });

      const search = async () => {
        const text = q.value.trim();
        if (!text) return;
        const m = text.match(/^(-?\d+(?:\.\d+)?)\s*[,，\s]\s*(-?\d+(?:\.\d+)?)$/);
        if (m) {
          const la = +m[1], ln = +m[2];
          if (la < -90 || la > 90 || ln < -180 || ln > 180) { st.textContent = '緯度・経度の範囲が正しくありません'; return; }
          place(la, ln, Math.max(zoom, 15)); st.textContent = ''; return;
        }
        st.textContent = '検索中…';
        try {
          // まずこのサーバー経由で検索する（OpenStreetMap の Nominatim を、アプリ名つきで呼ぶ）。サーバーから呼べないときだけ、ブラウザから直接呼ぶ
          let hit = null, reason = '';
          try {
            const r = await fetch(ep + '?action=geocode&q=' + encodeURIComponent(text), { cache: 'no-store' });
            const j = await readJson(r);
            if (!j.ok) throw new Error(j.error || r.status);
            hit = j.hit;
          } catch (e1) {
            reason = e1.message;
            const r = await fetch('https://nominatim.openstreetmap.org/search?format=json&limit=1&accept-language=ja&q=' + encodeURIComponent(text));
            if (!r.ok) throw new Error('HTTP ' + r.status);
            const a = await r.json();
            hit = Array.isArray(a) && a.length ? { lat: parseFloat(a[0].lat), lon: parseFloat(a[0].lon), name: String(a[0].display_name || text).split(',')[0] } : null;
          }
          if (!hit) { st.textContent = '見つかりませんでした'; return; }
          place(hit.lat, hit.lon, Math.max(zoom, 16));
          if (!mk.value.trim()) { mk.value = String(hit.name || text).replace(/[<>]/g, '').slice(0, 100); mk.dispatchEvent(new Event('input')); }
          st.textContent = '';
        } catch (e) { st.textContent = '検索できませんでした（' + (e.message || '通信を確認してください') + '）'; }
      };
      go.addEventListener('click', search);
      q.addEventListener('keydown', e => { if (e.key === 'Enter') { e.preventDefault(); search(); } });
      mk.addEventListener('input', () => { w.dataset.mk = mk.value.replace(/[<>]/g, ''); popup(); editor.dispatchEvent(new Event('input')); });
      hs.addEventListener('change', () => { out.style.height = hs.value + 'px'; w.dataset.mh = hs.value; if (map) map.invalidateSize(); editor.dispatchEvent(new Event('input')); });
      if (!w.dataset.lat) store();   // 新規に置いたときは、既定の位置を保存対象にする
    }

    // ---------- 動画 ----------
    // 入力されたURLから、動画の種類（yt/vm/nc/mp4）・ID・開始秒を取り出す。対応外なら null
    function parseVideoUrl(raw) {
      let u;
      try { u = new URL(String(raw).trim()); } catch (e) { return null; }
      if (!/^https?:$/.test(u.protocol)) return null;
      const h = u.hostname.replace(/^(www\.|m\.)/, '').toLowerCase();
      const secs = v => {
        if (!v) return 0;
        if (/^\d+$/.test(v)) return +v;
        const m = v.match(/^(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?$/i);
        return m ? (+m[1] || 0) * 3600 + (+m[2] || 0) * 60 + (+m[3] || 0) : 0;
      };
      let m;
      if (h === 'youtu.be') { m = u.pathname.match(/^\/([\w-]{11})/); if (m) return { vp: 'yt', vid: m[1], vt: secs(u.searchParams.get('t') || u.searchParams.get('start')) }; }
      if (h === 'youtube.com' || h === 'youtube-nocookie.com' || h === 'music.youtube.com') {
        const v = u.searchParams.get('v');
        if (v && /^[\w-]{11}$/.test(v)) return { vp: 'yt', vid: v, vt: secs(u.searchParams.get('t') || u.searchParams.get('start')) };
        m = u.pathname.match(/^\/(?:embed|shorts|live|v)\/([\w-]{11})/);
        if (m) return { vp: 'yt', vid: m[1], vt: secs(u.searchParams.get('t') || u.searchParams.get('start')) };
      }
      if (h === 'vimeo.com' || h === 'player.vimeo.com') {
        m = u.pathname.match(/(?:^|\/)(\d{6,12})(?:\/([0-9a-f]{6,20}))?(?:\/|$)/);
        if (m) { const hash = m[2] || u.searchParams.get('h') || ''; return { vp: 'vm', vid: m[1] + (/^[0-9a-f]{6,20}$/.test(hash) ? ':' + hash : ''), vt: 0 }; }
      }
      if (h === 'nicovideo.jp' || h === 'embed.nicovideo.jp' || h === 'nico.ms') {
        m = u.pathname.match(/(?:watch\/|^\/)((?:sm|nm|so)?\d{1,12})(?:$|[/?])/);
        if (m) return { vp: 'nc', vid: m[1], vt: secs(u.searchParams.get('from')) };
      }
      if (u.protocol === 'https:' && /\.(mp4|webm|ogg)$/i.test(u.pathname) && u.href.length <= 500) return { vp: 'mp4', vid: u.href, vt: 0 };
      return null;
    }
    function videoEmbedUrl(vp, vid, vt) {
      vt = +vt > 0 ? Math.floor(+vt) : 0;
      if (vp === 'yt') return 'https://www.youtube-nocookie.com/embed/' + vid + '?rel=0' + (vt ? '&start=' + vt : '');
      if (vp === 'vm') { const [id, hash] = vid.split(':'); return 'https://player.vimeo.com/video/' + id + (hash ? '?h=' + hash : ''); }
      if (vp === 'nc') return 'https://embed.nicovideo.jp/watch/' + vid + (vt ? '?from=' + vt : '');
      return '';
    }
    // 元の動画のページのURL（「元の動画を開く」・PDF・MD出力に使う）
    function videoPublicUrl(vp, vid, vt) {
      vt = +vt > 0 ? Math.floor(+vt) : 0;
      if (!vp || !vid) return '';
      if (vp === 'yt') return 'https://youtu.be/' + vid + (vt ? '?t=' + vt : '');
      if (vp === 'vm') { const [id, hash] = vid.split(':'); return 'https://vimeo.com/' + id + (hash ? '/' + hash : ''); }
      if (vp === 'nc') return 'https://www.nicovideo.jp/watch/' + vid;
      return vid;
    }
    function renderVideoWidget(w) {
      if (w.dataset.mInit) return;   // 作り直さない（入力のたびに呼ばれるため）
      w.dataset.mInit = '1';
      w.contentEditable = 'false';
      w.replaceChildren();
      const head = dbEl('pc-head'), ctl = dbEl('pc-ctl');
      const open = document.createElement('a');
      open.target = '_blank'; open.rel = 'noopener noreferrer'; open.textContent = '↗ 元の動画を開く'; open.hidden = true;
      const del = document.createElement('button');
      del.type = 'button'; del.className = 'pc-del edit-only'; del.textContent = '✕ 削除'; del.title = 'これを本文から取り除く';
      ctl.append(open, del);
      const title = document.createElement('span'); title.textContent = '動画';
      head.append(title, ctl);

      const bar = dbEl('pcv-bar edit-only');
      const q = document.createElement('input'); q.type = 'text'; q.className = 'pcv-q'; q.placeholder = '動画のURLを貼り付け（YouTube・Vimeo・ニコニコ動画・mp4）'; q.setAttribute('aria-label', '動画のURL');
      const go = document.createElement('button'); go.type = 'button'; go.textContent = '埋め込む';
      const as = selectEl('', '縦横比', [['169', '16:9'], ['43', '4:3'], ['916', '縦 9:16']], ['169', '43', '916'].includes(w.dataset.va) ? w.dataset.va : '169');
      const st = document.createElement('span'); st.className = 'pcv-st';
      bar.append(q, go, as, st);

      const box = dbEl('pcv-box');
      const pr = dbEl('pcv-print');
      w.append(head, bar, box, pr);

      const store = () => { editor.dispatchEvent(new Event('input')); };
      const draw = () => {
        box.replaceChildren();
        const vp = w.dataset.vp || '', vid = w.dataset.vid || '', vt = w.dataset.vt || '';
        box.className = 'pcv-box a' + (as.value || '169');
        const pub = videoPublicUrl(vp, vid, vt);
        open.hidden = !pub; if (pub) open.href = pub;
        pr.textContent = pub ? '［動画］ ' + pub : '';
        if (!pub) { box.className = 'pcv-box pcv-empty'; box.textContent = '上の欄に動画のURLを貼り付けて「埋め込む」を押してください'; return; }
        if (vp === 'mp4') {
          const v = document.createElement('video');
          v.controls = true; v.preload = 'metadata'; v.setAttribute('playsinline', ''); v.src = vid;
          v.addEventListener('error', () => { st.textContent = '動画を読み込めませんでした（URLを確認してください）'; });
          box.append(v);
        } else {
          const f = document.createElement('iframe');
          f.src = videoEmbedUrl(vp, vid, vt);
          f.loading = 'lazy'; f.title = '埋め込み動画'; f.allowFullscreen = true;
          f.setAttribute('allow', 'accelerometer; autoplay; clipboard-write; encrypted-media; gyroscope; picture-in-picture; fullscreen');
          f.setAttribute('referrerpolicy', 'strict-origin-when-cross-origin');
          f.setAttribute('sandbox', 'allow-scripts allow-same-origin allow-presentation allow-popups allow-popups-to-escape-sandbox');
          box.append(f);
        }
      };
      const apply = () => {
        const text = q.value.trim();
        if (!text) return;
        const p = parseVideoUrl(text);
        if (!p) { st.textContent = '対応していないURLです（YouTube・Vimeo・ニコニコ動画、または https の mp4/webm のURL）'; return; }
        st.textContent = '';
        w.dataset.vp = p.vp; w.dataset.vid = p.vid;
        if (p.vt > 0) w.dataset.vt = String(p.vt); else delete w.dataset.vt;
        q.value = ''; draw(); store();
      };
      go.addEventListener('click', apply);
      q.addEventListener('keydown', e => { if (e.key === 'Enter') { e.preventDefault(); apply(); } });
      q.addEventListener('paste', () => setTimeout(() => { if (parseVideoUrl(q.value)) apply(); }, 0));
      as.addEventListener('change', () => { w.dataset.va = as.value; draw(); store(); });
      draw();
    }

    function renderWidgets() {
      editor.querySelectorAll(WIDGET_SEL).forEach(w => {
        if (widgetClass(w) === 'papyru-video') { renderVideoWidget(w); return; }
        if (widgetClass(w) === 'papyru-db') { renderDbWidget(w); return; }
        if (widgetClass(w) === 'papyru-tkproj') { renderTkprojWidget(w); return; }
        if (widgetClass(w) === 'papyru-board') { renderBoardWidget(w); return; }
        if (widgetClass(w) === 'papyru-map') { renderMapWidget(w); return; }
        const toc = isToc(w);
        const cls = widgetClass(w);
        const known = !!currentId && byId.has(currentId);
        const items = [];   // {id|h, title, depth}
        const search = cls === 'papyru-search';
        const kw = search ? (w.dataset.kw || '') : '';
        if (search) {
          const terms = kw.toLowerCase().split(/[\s\u3000]+/).filter(Boolean);
          if (terms.length) {
            docs.filter(d => d.id !== currentId && terms.every(t => d.title.toLowerCase().includes(t)))
              .sort(byTitle).forEach(d => items.push({ id: d.id, title: d.title, depth: 0, status: d.status || '' }));
          }
        } else if (toc) {
          const hs = headingList(tocMax(w));
          const base = hs.length ? Math.min(...hs.map(h => +h.tagName[1])) : 1;
          // 最初の見出しが h2 でも、いちばん上の階層に見えるように、使われている最小の見出しを基準にする
          const all = headingList(3);
          hs.forEach(h => items.push({ h: all.indexOf(h), title: h.textContent.trim().replace(/\s+/g, ' '), depth: +h.tagName[1] - base }));
        } else if (known) {
          const all = cls === 'papyru-children-all';
          const walk = (pid, depth) => {
            for (const k of kids.get(pid) || []) {
              items.push({ id: k.id, title: k.title, depth, status: k.status || '' });
              if (all && depth < 20) walk(k.id, depth + 1);
            }
          };
          walk(currentId, 0);
        }
        const sig = [cls, known, kw, items.map(i => i.depth + ':' + (i.id || i.h) + ':' + i.title + ':' + (i.status || '')).join('|')].join('#');
        if (w.dataset.sig === sig) return;   // 変わっていなければ作り直さない
        w.dataset.sig = sig;
        w.contentEditable = 'false';
        const oldKw = w.querySelector('.pc-kw');
        const kwFocus = oldKw && document.activeElement === oldKw ? oldKw.selectionStart : -1;
        w.replaceChildren();

        const head = document.createElement('div');
        head.className = 'pc-head';
        const t = document.createElement('span');
        t.textContent = search ? 'キーワード一覧' : toc ? '目次' : '子ページ一覧';
        const ctl = document.createElement('span');
        ctl.className = 'pc-ctl edit-only';
        const sel = search ? null : toc
          ? selectEl('pc-level', '目次に入れる見出しの範囲',
              [['papyru-toc', '見出し1〜3'], ['papyru-toc-2', '見出し1〜2'], ['papyru-toc-1', '見出し1のみ']], cls)
          : selectEl('pc-kind', '表示する範囲',
              [['papyru-children', '直下のみ'], ['papyru-children-all', 'すべての子孫']], cls);
        const del = document.createElement('button');
        del.className = 'pc-del';
        del.type = 'button';
        del.textContent = '✕ 削除';
        del.title = 'これを本文から取り除く';
        if (search) {
          const inp = document.createElement('input');
          inp.type = 'text'; inp.className = 'pc-kw'; inp.value = kw;
          inp.placeholder = 'キーワード（空白区切りでAND）'; inp.title = 'タイトルにこの語を含むページを表示';
          ctl.append(inp, del);
        } else ctl.append(sel, del);
        head.append(t, ctl);
        if (search && kw) {
          const lab = document.createElement('span');
          lab.className = 'view-only'; lab.style.fontWeight = 'normal';
          lab.textContent = '「' + kw + '」';
          t.after(lab);
        }
        w.append(head);

        if (!items.length) {
          const m = document.createElement('div');
          m.className = 'pc-empty';
          m.textContent = search ? (kw ? '（「' + kw + '」を含むページはありません）' : '（キーワードを入力すると、タイトルに含むページが一覧されます）')
            : toc ? '（見出しがありません。見出し1〜3を設定すると、ここに目次が表示されます）'
            : known ? '（子ページはありません）' : '（保存すると、このページの子ページがここに表示されます）';
          w.append(m);
        }
        items.forEach(it => {
          const row = document.createElement('div');
          row.className = 'pc-row';
          row.style.paddingLeft = (it.depth * 1.4) + 'em';
          const isHeading = toc && !search;
          const b = document.createElement(isHeading ? 'span' : 'a');
          b.className = 'pc-item';
          if (isHeading) b.dataset.h = it.h; else { b.dataset.id = it.id; b.href = urlFor(it.id); }
          b.tabIndex = 0;
          b.setAttribute('role', 'link');
          b.textContent = it.title;
          const wb = statusBadge(it.status);
          if (wb) b.append(wb);
          row.append(b);
          w.append(row);
        });
        if (kwFocus >= 0) { const ni = w.querySelector('.pc-kw'); if (ni) { ni.focus(); ni.setSelectionRange(kwFocus, kwFocus); } }
      });
    }

    // 目次の項目：対応する見出しまでスクロールする
    function gotoHeading(item) {
      const h = headingList(3)[+item.dataset.h];
      if (!h) return;
      h.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }
    const openItem = item => { if (item.dataset.h !== undefined) gotoHeading(item); else load(item.dataset.id); };

    function insertWidget(cls, kw) {
      const s = getSelection();
      let top = s.rangeCount && editor.contains(s.anchorNode) ? s.anchorNode : null;
      while (top && top.parentNode !== editor) top = top.parentNode;
      const w = document.createElement('div');
      w.className = cls;
      if (kw !== undefined) w.dataset.kw = kw;
      const p = document.createElement('p');
      p.append(document.createElement('br'));
      if (!top) editor.append(w, p);
      else if (top.nodeType === 1 && top.tagName === 'P' && !top.textContent.trim() && !top.querySelector('img,table')) top.replaceWith(w, p);
      else {
        top.after(w);
        if (!w.nextElementSibling) w.after(p);
      }
      renderWidgets();
      const next = w.nextElementSibling;
      if (next && next.tagName === 'P') placeCaret(next);
      editor.dispatchEvent(new Event('input'));
      editor.focus();
      return w;
    }
    $('childrenBtn').addEventListener('mousedown', e => { e.preventDefault(); insertWidget('papyru-children'); });
    $('boardBtn').addEventListener('mousedown', e => {
      e.preventDefault();
      const w = insertWidget('papyru-board');
      const sel = w && w.querySelector('.pc-bsel');
      if (sel) sel.focus();   // そのままボードを選べる
    });
    $('tkBtn').addEventListener('mousedown', e => {
      e.preventDefault();
      const w = insertWidget('papyru-tkproj');
      const sel = w && w.querySelector('.pc-bsel');
      if (sel) sel.focus();   // そのままプロジェクトを選べる
    });
    $('mapBtn').addEventListener('mousedown', e => {
      e.preventDefault();
      const w = insertWidget('papyru-map');
      const inp = w && w.querySelector('.pcm-q');
      if (inp) inp.focus();   // そのまま場所名を入力できる
    });
    $('videoBtn').addEventListener('mousedown', e => {
      e.preventDefault();
      const w = insertWidget('papyru-video');
      const inp = w && w.querySelector('.pcv-q');
      if (inp) inp.focus();   // そのままURLを貼り付けられる
    });
    $('dbBtn').addEventListener('mousedown', e => {
      e.preventDefault();
      const w = insertWidget('papyru-db');
      const sel = w && w.querySelector('.pc-dbsel');
      if (sel) sel.focus();   // そのままクエリを選べる
    });
    $('searchBtn').addEventListener('mousedown', e => {
      e.preventDefault();
      const s = getSelection();
      const def = s.rangeCount && editor.contains(s.anchorNode) ? s.toString().trim() : '';
      const kw = prompt('タイトルに含まれるキーワード（空白区切りで複数指定するとAND）', def);
      if (kw === null) return;
      insertWidget('papyru-search', kw.trim());
    });
    // キーワード欄：入力に合わせて一覧をその場で絞り込む
    editor.addEventListener('input', e => {
      const t = e.target;
      if (t.classList && t.classList.contains('pc-kw') && mode === 'edit') t.closest(WIDGET_SEL).dataset.kw = t.value;
    }, true);
    $('tocBtn').addEventListener('mousedown', e => { e.preventDefault(); insertWidget('papyru-toc'); });

    editor.addEventListener('click', e => {
      const item = e.target.closest && e.target.closest('.pc-item');
      if (item) {
        // 一覧のページ項目は本物のリンク：修飾キー付き・中ボタンはブラウザに任せる（新しいタブ／ウィンドウ）
        if (item.tagName === 'A' && (e.ctrlKey || e.metaKey || e.shiftKey || e.button !== 0)) return;
        e.preventDefault(); openItem(item); return;
      }
      const del = e.target.closest && e.target.closest('.pc-del');
      if (del && mode === 'edit') {
        del.closest(WIDGET_SEL).remove();
        editor.dispatchEvent(new Event('input'));
      }
    });
    editor.addEventListener('keydown', e => {
      const item = e.target.closest && e.target.closest('.pc-item');
      if (item && (e.key === 'Enter' || e.key === ' ')) { e.preventDefault(); openItem(item); }
    });
    editor.addEventListener('change', e => {
      const t = e.target;
      if (!t.classList || mode !== 'edit' || !(t.classList.contains('pc-kind') || t.classList.contains('pc-level'))) return;
      t.closest(WIDGET_SEL).className = t.value;
      editor.dispatchEvent(new Event('input'));
    });

    // ---------- 表 ----------
    function curCell() {
      const s = getSelection();
      if (!s.rangeCount) return null;
      let n = s.anchorNode;
      if (n && n.nodeType === 3) n = n.parentNode;
      const c = n && n.closest ? n.closest('td,th') : null;
      return c && editor.contains(c) ? c : null;
    }
    function makeCell(tag) {
      const c = document.createElement(tag);
      c.appendChild(document.createElement('br'));
      return c;
    }
    function placeCaret(cell) {
      const r = document.createRange();
      r.selectNodeContents(cell);
      r.collapse(true);
      const s = getSelection();
      s.removeAllRanges();
      s.addRange(r);
    }
    function insertTable() {
      let html = '<table><tbody>';
      for (let r = 0; r < 3; r++) {
        html += '<tr>' + (r === 0 ? '<th><br></th>' : '<td><br></td>').repeat(3) + '</tr>';
      }
      html += '</tbody></table><p><br></p>';
      const before = new Set(editor.querySelectorAll('table'));
      document.execCommand('insertHTML', false, html);
      const t = Array.from(editor.querySelectorAll('table')).find(x => !before.has(x));
      if (t) { const c = t.querySelector('th,td'); if (c) placeCaret(c); }
      editor.dispatchEvent(new Event('input'));
    }
    function tableOp(op) {
      const cell = curCell();
      if (!cell) { msg('先に、表のセルの中にカーソルを置いてください', true); return; }
      const row = cell.parentNode;
      const table = cell.closest('table');
      const rows = Array.from(table.rows);
      const idx = cell.cellIndex;
      let focus = cell;
      if (op === 'rowAdd') {
        const nr = document.createElement('tr');
        Array.from(row.cells).forEach(() => nr.appendChild(makeCell('td')));
        row.parentNode.insertBefore(nr, row.nextSibling);
        focus = nr.cells[Math.min(idx, nr.cells.length - 1)];
      } else if (op === 'rowDel') {
        if (rows.length <= 1) { table.remove(); focus = null; }
        else {
          const next = row.nextElementSibling || row.previousElementSibling;
          row.remove();
          focus = next.cells[Math.min(idx, next.cells.length - 1)];
        }
      } else if (op === 'colAdd') {
        rows.forEach(r => {
          const ref = r.cells[idx];
          const nc = makeCell(ref && ref.tagName === 'TH' ? 'th' : 'td');
          r.insertBefore(nc, ref ? ref.nextSibling : null);
        });
        focus = row.cells[idx + 1];
      } else if (op === 'colDel') {
        if (row.cells.length <= 1) { table.remove(); focus = null; }
        else {
          rows.forEach(r => { if (r.cells[idx]) r.cells[idx].remove(); });
          focus = row.cells[Math.min(idx, row.cells.length - 1)];
        }
      } else if (op === 'tblDel') {
        table.remove(); focus = null;
      }
      if (focus) placeCaret(focus);
      editor.focus();
      editor.dispatchEvent(new Event('input'));
    }
    // ---------- 字下げ（Tab / Shift+Tab） ----------
    const MAX_INDENT = 6;
    const levelOf = el => { const m = /\bind([1-6])\b/.exec(el.className || ''); return m ? +m[1] : 0; };
    function setLevel(el, n) {
      el.className = (el.className || '').replace(/\bind[1-6]\b/g, '').trim();
      if (n > 0) el.classList.add('ind' + n);
      if (!el.className) el.removeAttribute('class');
    }
    // 選択範囲に掛かっている要素（選択の終わりが、その要素の先頭ぴったりのときは含めない）
    function inRange(sel, selector, filter) {
      const r = sel.getRangeAt(0);
      return Array.from(editor.querySelectorAll(selector)).filter(el => {
        if (filter && !filter(el)) return false;
        if (!r.intersectsNode(el)) return false;
        if (!r.collapsed && el.contains(r.endContainer)) {
          const t = document.createRange();
          t.setStart(el, 0);
          t.setEnd(r.endContainer, r.endOffset);
          if (t.toString() === '') return false;
        }
        return true;
      });
    }
    const outermost = list => list.filter(li => !list.some(o => o !== li && o.contains(li)));

    function listIndent(lis) {
      lis.forEach(li => {
        const prev = li.previousElementSibling;
        if (!prev || prev.tagName !== 'LI') return;   // 先頭の項目は、これ以上深くできない
        let sub = prev.lastElementChild;
        if (!sub || !/^(UL|OL)$/.test(sub.tagName)) {
          sub = document.createElement(li.parentNode.tagName.toLowerCase());
          prev.appendChild(sub);
        }
        sub.appendChild(li);
      });
    }
    // 入れ子を1段浅くする。最上位の項目があれば true（段落へ戻す処理を呼び出し側で行う）
    function listOutdent(lis) {
      let top = false;
      lis.slice().reverse().forEach(li => {
        const list = li.parentNode, outer = list.parentNode;
        if (!outer || outer.tagName !== 'LI') { top = true; return; }
        const trailing = [];
        for (let n = li.nextElementSibling; n; n = n.nextElementSibling) trailing.push(n);
        if (trailing.length) {   // 後ろの項目は、この項目の子になる
          let sub = li.lastElementChild;
          if (!sub || !/^(UL|OL)$/.test(sub.tagName)) {
            sub = document.createElement(list.tagName.toLowerCase());
            li.appendChild(sub);
          }
          trailing.forEach(n => sub.appendChild(n));
        }
        outer.parentNode.insertBefore(li, outer.nextSibling);
        if (!list.children.length) list.remove();
      });
      return top;
    }

    function cellNav(cell, back) {
      const table = cell.closest('table');
      const cells = Array.from(table.querySelectorAll('th,td'));
      const i = cells.indexOf(cell);
      if (back) { if (i > 0) placeCaret(cells[i - 1]); return; }
      if (i < cells.length - 1) { placeCaret(cells[i + 1]); return; }
      tableOp('rowAdd');   // 最後のセルで Tab を押すと、行を足して先頭へ
      placeCaret(table.rows[table.rows.length - 1].cells[0]);
    }

    // dir: +1 = 字下げ（Tab） / -1 = 戻す（Shift+Tab）
    function indentSelection(dir) {
      const sel = getSelection();
      if (!sel.rangeCount || !editor.contains(sel.anchorNode)) return;
      const a = sel.anchorNode.nodeType === 3 ? sel.anchorNode.parentNode : sel.anchorNode;
      const preEl = a.closest('pre');
      if (preEl && editor.contains(preEl)) { codeIndent(preEl, dir); return; }

      const sv = { an: sel.anchorNode, ao: sel.anchorOffset, fn: sel.focusNode, fo: sel.focusOffset };
      const restore = () => {
        if (editor.contains(sv.an) && editor.contains(sv.fn)) {
          try { sel.setBaseAndExtent(sv.an, sv.ao, sv.fn, sv.fo); } catch (e) { /* 位置が変わっても続行 */ }
        }
      };
      // 選択が子リストの中だけに収まるときは、親の項目は対象にしない
      const rg = sel.getRangeAt(0);
      const lis = outermost(inRange(sel, 'li', li => !Array.from(li.children).some(c =>
        /^(UL|OL)$/.test(c.tagName) && c.contains(rg.startContainer) && c.contains(rg.endContainer))));
      const cell = curCell();
      let changed = false;

      if (lis.length) {
        if (dir > 0) listIndent(lis);
        else if (listOutdent(lis)) { restore(); document.execCommand('outdent'); }
        changed = true;
      } else if (cell && sel.focusNode && cell.contains(sel.focusNode)) {
        cellNav(cell, dir < 0);
        return;
      }
      let blocks = inRange(sel, 'p,h1,h2,h3,div',
        el => !el.querySelector('p,h1,h2,h3,div,li,table,ul,ol') && !el.closest('li') && !el.closest('table') && !el.closest(WIDGET_SEL));
      if (!lis.length && !blocks.length) {   // 行が段落になっていない（直接の文字など）
        document.execCommand('formatBlock', false, 'p');
        blocks = inRange(getSelection(), 'p,h1,h2,h3,div',
          el => !el.querySelector('p,h1,h2,h3,div,li,table,ul,ol') && !el.closest('li') && !el.closest('table') && !el.closest(WIDGET_SEL));
      }
      blocks.forEach(el => {
        const n = Math.max(0, Math.min(MAX_INDENT, levelOf(el) + dir));
        if (n !== levelOf(el)) { setLevel(el, n); changed = true; }
      });
      restore();
      if (changed) editor.dispatchEvent(new Event('input'));
    }

    let tabEscape = false;   // Esc の次の Tab は、通常どおり次の部品へ移動する（キーボードの出口）
    editor.addEventListener('keydown', e => {
      if (mode !== 'edit' || e.isComposing) return;
      if (e.target.closest && e.target.closest(WIDGET_SEL)) return;
      if (['Shift', 'Control', 'Alt', 'Meta'].includes(e.key)) return;
      if (e.key === 'Escape') { tabEscape = true; return; }
      if (e.key !== 'Tab') { tabEscape = false; return; }
      if (tabEscape) { tabEscape = false; return; }
      if (e.ctrlKey || e.altKey || e.metaKey) return;
      e.preventDefault();
      indentSelection(e.shiftKey ? -1 : 1);
    });
    $('indentBtn').addEventListener('mousedown', e => { e.preventDefault(); editor.focus(); indentSelection(1); });
    $('outdentBtn').addEventListener('mousedown', e => { e.preventDefault(); editor.focus(); indentSelection(-1); });

    $('tblInsert').addEventListener('mousedown', e => { e.preventDefault(); insertTable(); editor.focus(); });
    document.querySelectorAll('[data-tbl]').forEach(btn =>
      btn.addEventListener('mousedown', e => { e.preventDefault(); tableOp(btn.dataset.tbl); }));

    const onMouseDown = (el, fn) => el.addEventListener('mousedown', e => { e.preventDefault(); fn(); });
    onMouseDown($('pagelink'), openPicker);
    onMouseDown($('unlinkBtn'), unlinkSelection);
    onMouseDown($('wikipediaBtn'), insertWikipediaLink);
    onMouseDown($('ticketBtn'), openTicketPicker);
    onMouseDown($('popopen'), () => { if (popAnchor) openLink(popAnchor); });
    onMouseDown($('popnew'), () => { if (popAnchor) openLinkNewTab(popAnchor); });
    onMouseDown($('popedit'), () => { if (popAnchor) editPageLink(popAnchor); });
    onMouseDown($('popremove'), () => {
      if (!popAnchor) return;
      removeAnchor(popAnchor);
      dirty = true;
      msg('リンクを解除しました');
      updatePop();
    });

    $('save').onclick = save;
    $('editBtn').onclick = () => setMode('edit');
    $('saveView').onclick = saveAndView;
    $('cancelEdit').onclick = cancelEdit;
    $('histBtn').onclick = openHistory;
    $('blBtn').onclick = () => { if (currentId) MetisaUI.backlinks({ url: ep + '?action=backlinks&id=' + encodeURIComponent(currentId), title: '被リンク：' + (titleOf(currentId) || deriveTitle()) }); };
    // PDF出力：ブラウザの印刷機能を使う（日本語フォントはブラウザ任せで確実）。ファイル名の既定値はページタイトルになる
    // 地図（Leaflet）は、画面の大きさで描いたタイル画像をそのまま使うため、印刷でページ幅が変わると、タイルが欠けたり位置がずれたりして灰色になる。
    // 印刷の前に、地図を印刷幅の固定の大きさにして描き直し、タイルが読み込まれるのを待ってから印刷する。
    const PRINT_MAP_WIDTH = 660;
    function mapsForPrint() { return Array.from(editor.querySelectorAll('.pcm-map')).filter(o => o._lmap); }
    async function prepMapsForPrint() {
      await Promise.all(mapsForPrint().map(async o => {
        const [la, ln, z] = o._lview();
        o.style.width = PRINT_MAP_WIDTH + 'px'; o.style.maxWidth = '100%'; o.style.marginLeft = 'auto'; o.style.marginRight = 'auto';
        o._lmap.invalidateSize({ animate: false });
        o._lmap.setView([la, ln], z, { animate: false });
        o._lmap.closePopup();
        await new Promise(res => {
          const done = () => { clearTimeout(timer); o._ltiles.off('load', done); res(); };
          const timer = setTimeout(done, 5000);
          if (!o._ltiles.isLoading()) { setTimeout(done, 300); return; }   // すでに全部読み込み済み
          o._ltiles.on('load', done);
        });
        try { await snapshotMap(o); } catch (e) { console.warn('地図の画像化に失敗（動く地図のまま印刷します）', e); }
      }));
    }
    // 動く地図（Leaflet）は、ブラウザや印刷の設定によっては印刷で灰色になることがあるため、印刷の間だけ、いま見えている地図を1枚の画像にして差し替える。
    // タイルをCORSつきで取り直して canvas に描く。取れなかったときは、画像にせず、動く地図のまま印刷する。
    async function snapshotMap(o) {
      const c = o.getBoundingClientRect(), W = Math.round(c.width), H = Math.round(c.height), K = 2;
      if (!W || !H) return false;
      const cv = document.createElement('canvas'); cv.width = W * K; cv.height = H * K;
      const ctx = cv.getContext('2d');
      ctx.fillStyle = '#e8ecef'; ctx.fillRect(0, 0, cv.width, cv.height);
      const rel = el => { const r = el.getBoundingClientRect(); return [(r.left - c.left) * K, (r.top - c.top) * K, r.width * K, r.height * K]; };
      const tiles = Array.from(o.querySelectorAll('img.leaflet-tile-loaded'));
      if (!tiles.length) return false;
      const bitmaps = await Promise.all(tiles.map(async img => {
        const res = await fetch(img.currentSrc || img.src, { mode: 'cors' });
        if (!res.ok) throw new Error('tile ' + res.status);
        return createImageBitmap(await res.blob());
      }));
      tiles.forEach((img, i) => { const [x, y, w, h] = rel(img); ctx.drawImage(bitmaps[i], x, y, w, h); });
      const icons = Array.from(o.querySelectorAll('.leaflet-marker-shadow, .leaflet-marker-icon'));
      await Promise.all(icons.map(img => img.complete ? null : new Promise(res => { img.onload = img.onerror = res; })));
      icons.forEach(img => { const [x, y, w, h] = rel(img); if (w && h) ctx.drawImage(img, x, y, w, h); });
      ctx.font = (11 * K) + 'px sans-serif'; ctx.textBaseline = 'middle';
      const credit = '© OpenStreetMap contributors', tw = ctx.measureText(credit).width;
      ctx.fillStyle = 'rgba(255,255,255,.8)'; ctx.fillRect(cv.width - tw - 12 * K, cv.height - 18 * K, tw + 12 * K, 18 * K);
      ctx.fillStyle = '#333'; ctx.fillText(credit, cv.width - tw - 6 * K, cv.height - 9 * K);
      const img = document.createElement('img');
      img.className = 'pcm-snap'; img.alt = '地図'; img.src = cv.toDataURL('image/png');
      img.style.cssText = 'width:' + W + 'px;max-width:100%;height:auto';
      o.parentNode.insertBefore(img, o.nextSibling); o.parentNode.classList.add('has-snap');
      await (img.decode ? img.decode().catch(() => {}) : Promise.resolve());
      return true;
    }
    function restoreMapsAfterPrint() {
      editor.querySelectorAll('.pcm-snap').forEach(i => i.remove());
      editor.querySelectorAll('.papyru-map.has-snap').forEach(w => w.classList.remove('has-snap'));
      mapsForPrint().forEach(o => { o.style.width = o.style.maxWidth = o.style.marginLeft = o.style.marginRight = ''; o._lmap.invalidateSize({ animate: false }); });
    }
    function exportPdf() {
      const t = deriveTitle();
      const stSel = $('docStatus'), st = stSel && stSel.value ? stSel.options[stSel.selectedIndex].text : '';
      const first = (editor.firstElementChild ? editor.firstElementChild.textContent : '').trim();
      $('printTitle').textContent = first === t || first.startsWith(t) ? '' : t;   // 本文の1行目がタイトルそのものなら、二重に出さない
      $('printTitle').style.display = $('printTitle').textContent ? '' : 'none';
      const withMeta = $('pdfMeta').checked;
      document.body.classList.toggle('print-plain', $('pdfPlain').checked);
      // メタ情報：パンくず・ステータス・更新日・更新者・ID・履歴・出力日時（1項目1行にせず、項目ごとに「／」で区切って並べる）
      const crumbBox = $('crumbs');
      const crumbs = !crumbBox.hidden ? Array.from(crumbBox.childNodes).map(n => n.textContent.trim()).filter(x => x && x !== '›').join(' › ') : t;
      const dm = currentId ? docMeta : null;
      const metaLines = [
        'パンくず：' + crumbs,
        ['ステータス：' + (st || 'なし'), currentTags.length && 'タグ：' + currentTags.map(t => '#' + t).join(' '), dm && 'ID：' + currentId, dm && '履歴：' + dm.revisions + '件'].filter(Boolean).join('　／　'),
        [dm && '更新日：' + dm.updated, dm && dm.updater && '更新者：' + dm.updater.name, '出力：' + new Date().toLocaleString('ja-JP')].filter(Boolean).join('　／　')
      ].filter(Boolean);
      $('printMeta').textContent = !withMeta ? '' : metaLines.join('\n');
      $('printMeta').style.display = withMeta ? '' : 'none';
      $('printhead').classList.toggle('empty', !withMeta && !$('printTitle').textContent);
      const old = document.title; document.title = t;
      let done = false;
      const restore = () => { if (done) return; done = true; document.title = old; document.body.classList.remove('print-plain'); restoreMapsAfterPrint(); window.removeEventListener('afterprint', restore); };
      window.addEventListener('afterprint', restore);
      prepMapsForPrint().catch(() => {}).then(() => setTimeout(() => { window.print(); setTimeout(restore, 1000); }, 50));
    }
    $('pdfBtn').onclick = exportPdf;
    try { $('pdfMeta').checked = localStorage.getItem('wiki_pdfmeta') !== '0'; } catch (e) {}
    try { $('pdfPlain').checked = localStorage.getItem('wiki_pdfplain') === '1'; } catch (e) {}
    $('pdfPlain').onchange = () => { try { localStorage.setItem('wiki_pdfplain', $('pdfPlain').checked ? '1' : '0'); } catch (e) {} };
    $('pdfMeta').onchange = () => { try { localStorage.setItem('wiki_pdfmeta', $('pdfMeta').checked ? '1' : '0'); } catch (e) {} };
    $('histclose').onclick = closeHistory;
    $('histrestore').onclick = restoreRevision;
    $('copyLink').onclick = copyLink;
    $('tabView').onclick = () => setHistTab('view');
    $('tabDiff').onclick = () => setHistTab('diff');
    $('diffbase').onchange = refreshDiff;
    histDlg.addEventListener('click', e => { if (e.target === histDlg) closeHistory(); });
    $('histlist').addEventListener('click', e => {
      const b = e.target.closest('button[data-rev]');
      if (b) showRevision(b.dataset.rev);
    });
    $('histview').addEventListener('click', e => { if (e.target.closest('a')) e.preventDefault(); });
    $('new').onclick = newDoc;
    $('addchild').onclick = addChild;
    $('moveBtn').onclick = openParentPicker;
    $('delBtn').onclick = deleteDoc;
    // 「wiki」のタイトル：ホームを開く（Ctrl/Cmd+クリックや中クリックは、ふつうのリンクとして新しいタブで開く）
    $('homeLink').addEventListener('click', e => {
      if (e.ctrlKey || e.metaKey || e.shiftKey || e.button !== 0) return;
      e.preventDefault();
      showRecent();
    });
    $('menu').onclick = () => document.body.classList.toggle('side-closed');
    listEl.addEventListener('click', e => {
      const t = e.target.closest('button[data-toggle]');
      if (t) {   // ▶▼ で子ページの表示を切り替える
        const id = t.dataset.toggle;
        if (!collapsed.delete(id)) collapsed.add(id);
        saveCollapsed();
        renderList();
        return;
      }
      const b = e.target.closest('button[data-id]');
      if (b) load(b.dataset.id);
    });

    $('crumbs').addEventListener('click', e => {
      const b = e.target.closest('button[data-id]');
      if (b) load(b.dataset.id);
    });

    pickFilter.addEventListener('input', renderPicker);
    pickFilter.addEventListener('keydown', e => {
      if (e.key === 'Enter') {
        // フォーカスがエディタに移るため、Enter が本文に入力されないよう既定動作を止める
        e.preventDefault();
        if (e.isComposing) return;   // 日本語入力の変換確定のEnterでは選択しない
        const first = pickList.querySelector('button[data-id]:not([data-top])');
        if (pickerMode === 'parent') { if (first) applyChoice(first.dataset.id); return; }
        if (!pickedId && first) applyChoice(first.dataset.id);   // 未選択なら先頭を選ぶ
        else if (pickedId) confirmPick(pickedId);                 // 選択済みならOK
      }
    });
    $('linktext').addEventListener('keydown', e => {
      if (e.key !== 'Enter') return;
      e.preventDefault();
      if (e.isComposing) return;
      if (pickedId) applyPageLink(pickedId); else pickFilter.focus();
    });
    $('pickok').onclick = () => { if (pickedId) confirmPick(pickedId); };
    pickList.addEventListener('dblclick', e => {
      const b = e.target.closest('button[data-id]');
      if (b && pickerMode !== 'parent') { applyChoice(b.dataset.id); confirmPick(b.dataset.id); }
    });
    pickList.addEventListener('click', e => {
      const b = e.target.closest('button[data-id]');
      if (b) applyChoice(b.dataset.id);
    });
    $('pickcancel').onclick = closePicker;
    picker.addEventListener('click', e => { if (e.target === picker) closePicker(); });
    document.addEventListener('keydown', e => {
      if (e.key !== 'Escape') return;
      if (!picker.hidden) closePicker();
      else if (!histDlg.hidden) closeHistory();
    });

    // 閲覧モード：リンクをクリックすると、そのページ（外部URLなら新しいタブ）を開く。
    // 編集モード：クリックでは移動せず（カーソルを置くだけ）、Ctrl/Cmd+クリックで開く。
    // ふつうのブラウザのリンクと同じ操作にする：
    //  閲覧：クリック＝開く／Ctrl(Cmd)+クリック＝新しいタブ／Shift+クリック＝新しいウィンドウ／中ボタン＝新しいタブ／右クリック・スマホの長押し＝ブラウザのメニュー
    //  編集：クリック＝カーソルを置く／Ctrl(Cmd)+クリック・中ボタン＝新しいタブで開く（編集中のページは離れない）／スマホはポップアップの「開く」「新しいタブ」
    editor.addEventListener('click', e => {
      const a = e.target.closest && e.target.closest('a');
      if (!a || a.classList.contains('pc-item')) return;
      if (mode === 'view') {
        if (e.button !== 0) return;
        const modified = e.ctrlKey || e.metaKey || e.shiftKey;
        if (docIdOf(a) && !modified) { e.preventDefault(); openLink(a); }
        return;   // 修飾キー付き・外部URLは、実URLを持つ本物のリンクとしてブラウザに任せる
      }
      e.preventDefault();
      if (e.ctrlKey || e.metaKey) openLinkNewTab(a);
    });
    editor.addEventListener('auxclick', e => {
      if (mode !== 'edit' || e.button !== 1) return;
      const a = e.target.closest && e.target.closest('a');
      if (!a || a.classList.contains('pc-item')) return;
      e.preventDefault();
      openLinkNewTab(a);
    });

    editor.addEventListener('input', () => {
      dirty = true;
      updateTitleLabel();
    });
    document.addEventListener('selectionchange', updatePop);
    main.addEventListener('scroll', updatePop, { passive: true });
    window.addEventListener('resize', updatePop);

    // 貼り付けはプレーンテキスト化して書式の混入を防ぐ
    editor.addEventListener('paste', e => {
      e.preventDefault();
      const text = (e.clipboardData || window.clipboardData).getData('text/plain');
      document.execCommand('insertText', false, text);
    });

    document.addEventListener('keydown', e => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 's' && mode === 'edit') {
        e.preventDefault();
        save();
      }
    });

    window.addEventListener('beforeunload', e => {
      if (dirty) { e.preventDefault(); e.returnValue = ''; }
    });

    // 画面が狭い端末ではサイドバーを閉じた状態で始める
    if (window.innerWidth <= 720) document.body.classList.add('side-closed');
    setMode('edit');   // 起動直後は、新しいページを編集モードで開いている
    updateTitleLabel();
    // ブラウザの「戻る／進む」：URLのIDに合わせて開く
    window.addEventListener('popstate', async () => {
      const id = idFromLocation();
      const wantNew = !id && new URLSearchParams(location.search).get('new') === '1';
      let ok;
      if (id) ok = await load(id, { url: 'none' });
      else if (wantNew) {
        if (!MetisaUI.discardOk(dirty, '破棄して新規作成しますか？')) ok = false;
        else { startNew('', { noUrl: true }); ok = true; }
      } else ok = await showRecent({ url: 'none' });   // IDなし＝ホーム
      if (!ok) syncUrl(currentId || '@new', 'push');   // 移動しなかったときは、アドレスバーを元に戻す   // 移動しなかったときは、アドレスバーを元に戻す
    });

    // wiki/ 直下は最近の更新画面なので、一覧を取得する前から最近の更新枠を出す（作成画面を一瞬見せない）
    if (!INITIAL_ID && !idFromLocation() && new URLSearchParams(location.search).get('new') !== '1') {
      document.body.classList.add('show-recent');
      document.title = 'wiki';
      try { $('rvList').innerHTML = '<div style="color:#888;padding:12px 4px">読み込み中…</div>'; } catch (e) {}
    }
    refresh()
      .then(async () => {
        const id = INITIAL_ID || idFromLocation();
        if (!id) {
          if (new URLSearchParams(location.search).get('new') === '1') return;   // ?new=1 は新規作成
          await showRecent({ url: 'replace' });                                   // wiki/ の直下＝ホーム（最近の更新）
          return;
        }
        if (!(await load(id, { url: 'replace' }))) await showRecent({ url: 'replace' });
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

  # ---- 地図の場所検索（OpenStreetMap の Nominatim を、サーバーから呼ぶ） ----
  # ブラウザから直接呼ぶと、参照元（Referer）の有無・広告ブロック・通信制限などで弾かれることがあるため、
  # アプリの名前を名乗った上でサーバーから呼ぶ（Nominatim の利用ルール）。同じ検索語は30日間ファイルに残して、呼び出しを減らす。
  GEOCODE_URL = 'https://nominatim.openstreetmap.org/search'
  GEOCODE_TTL = 30 * 24 * 3600

  def geocode_dir
    File.join(DATA_DIR, 'geocode')
  end

  def geocode_lookup(q)
    uri = URI(GEOCODE_URL)
    uri.query = URI.encode_www_form('format' => 'json', 'limit' => '1', 'accept-language' => 'ja', 'q' => q)
    http = Net::HTTP.new(uri.host, uri.port)
    http.use_ssl = (uri.scheme == 'https')
    http.open_timeout = 6
    http.read_timeout = 8
    req = Net::HTTP::Get.new(uri)
    site = permalink_base.to_s.start_with?('http') ? permalink_base : "https://#{ENV['HTTP_HOST'].to_s.empty? ? 'localhost' : ENV['HTTP_HOST']}/"
    req['User-Agent'] = "Metisa-wiki/1.0 (#{site})"
    req['Referer'] = site
    req['Accept-Language'] = 'ja'
    res = http.request(req)
    raise "検索サービスの応答が不正です（HTTP #{res.code}）" unless res.code == '200'
    hit = JSON.parse(res.body.to_s.dup.force_encoding('UTF-8')).first
    return nil unless hit.is_a?(Hash)
    { 'lat' => hit['lat'].to_f, 'lon' => hit['lon'].to_f, 'name' => hit['display_name'].to_s.split(',').first.to_s.strip[0, 100] }
  end

  def handle_geocode(cgi)
    q = cgi['q'].to_s.dup.force_encoding('UTF-8').scrub.gsub(/[[:cntrl:]]+/, ' ').strip[0, 200].to_s
    return send_json(cgi, { ok: false, error: '検索語が空です' }, 'BAD_REQUEST') if q.empty?
    file = File.join(geocode_dir, Digest::SHA256.hexdigest(q.downcase)[0, 32] + '.json')
    if File.file?(file) && Time.now - File.mtime(file) < GEOCODE_TTL
      cached = JSON.parse(File.read(file, encoding: 'utf-8')) rescue nil
      return send_json(cgi, { ok: true, found: !cached['hit'].nil?, hit: cached['hit'] }) if cached.is_a?(Hash)
    end
    hit = geocode_lookup(q)
    begin
      Dir.mkdir(geocode_dir, 0o700) unless Dir.exist?(geocode_dir)
      File.write(file, JSON.generate('q' => q, 'hit' => hit))
      File.chmod(0o600, file)
    rescue SystemCallError, IOError => e
      warn "[wiki geocode cache] #{e.class}: #{e.message}"
    end
    send_json(cgi, { ok: true, found: !hit.nil?, hit: hit })
  rescue StandardError => e
    warn "[wiki geocode] #{e.class}: #{e.message}"
    send_json(cgi, { ok: false, error: e.message.to_s[0, 120] }, 'BAD_GATEWAY')
  end

  def dispatch(cgi)
    action = requested_action(cgi)
    case action
    when 'manifest' then handle_manifest(cgi)
          when 'list', 'load', 'save', 'move', 'status', 'tags', 'emoji', 'delete', 'history', 'revision', 'backlinks', 'upload', 'image', 'geocode'
      email = current_email(cgi)
      return send_json(cgi, { ok: false, error: 'login required' }, 'AUTH_REQUIRED') unless email

      case action
      when 'list'     then handle_list(cgi)
      when 'load'     then handle_load(cgi)
      when 'move'     then handle_move(cgi)
      when 'status'   then handle_status(cgi)
      when 'tags'     then handle_tags(cgi)
      when 'emoji'    then handle_emoji(cgi)
      when 'delete'   then handle_delete(cgi)
      when 'history'  then handle_history(cgi)
      when 'backlinks' then handle_backlinks(cgi)
      when 'revision' then handle_revision(cgi)
      when 'upload'   then handle_upload(cgi)
      when 'image'    then handle_image(cgi)
      when 'geocode'  then handle_geocode(cgi)
      else                 handle_save(cgi, email)
      end
    else
      email = current_email(cgi)
      rid   = requested_id(cgi)
      if email
        page = PAGE.sub('{{ICONS}}') { icon_links }
                   .sub('{{SCRIPT_JS}}') { js_literal(script_path) }
                   .sub('{{PERMA_JS}}') { js_literal(permalink_base) }
                   .sub('{{TICKET_JS}}') { js_literal(ticket_base) }
                   .sub('{{BOARD_JS}}') { js_literal(board_base) }
                   .sub('{{DB_JS}}') { js_literal(db_base) }
                   .sub('{{LEAFLET_JS}}') { js_literal(leaflet_base) }
                   .sub('{{ID_JS}}') { js_literal(rid) }   # ID 指定なし＝ホーム画面
                   .sub('{{DOC_JS}}') do                                           # 最初に開くページの内容も、HTMLに埋め込む
                     doc = begin
                       (rid.empty? ? nil : doc_payload(rid))
                     rescue StandardError => e
                       warn "[wiki] initial doc: #{e.class}: #{e.message}"
                       nil
                     end
                     js_literal(JSON.generate(doc))
                   end
                   .gsub('{{SCRIPT_HTML}}') { CGI.escapeHTML(script_path) }
                   .sub('{{EMAIL}}') { CGI.escapeHTML(email) }
        send_html(cgi, page)
      else
        login_url = script_path + '?action=login' + (rid.empty? ? '' : "&id=#{rid}")
        send_html(cgi, LOGIN_PAGE.sub('{{ICONS}}') { icon_links }.sub('{{LOGIN_URL}}') { CGI.escapeHTML(login_url) })
      end
    end
  end

end
