# frozen_string_literal: true
require 'cgi'
require 'json'
require 'net/http'
require 'openssl'
require 'securerandom'
require 'digest'
require 'uri'
require 'time'
require 'zlib'
require 'stringio'
require 'socket'
require 'ipaddr'
require 'rexml/document'

# Feed: RSS / Atom リーダー。購読と既読・スターはユーザーごとに分けて保存する（共有はしない）。
#   data/feed/u_<メールのハッシュ>/feeds.json         購読の一覧
#   data/feed/u_<メールのハッシュ>/items/<feedID>.json  取得済みの記事（既読・スター付き）
module FeedApp
  extend self
  BASE_DIR     = File.expand_path('..', File.dirname(__FILE__))
  DATA_DIR     = File.join(BASE_DIR, 'data', 'feed')
  CONFIG_PATH  = File.join(BASE_DIR, 'config', 'config.json')
  ID_RE        = /\A[a-f0-9]{12}\z/
  MAX_FEEDS    = 200
  MAX_ITEMS    = 300            # 1つの購読あたりに保持する記事数（スター付きは超えても残す）
  MAX_BODY     = 3_000_000      # 取得するフィード1つの最大サイズ
  MAX_HTML     = 200_000        # 記事1件の本文の最大サイズ
  MIN_REFRESH  = 60             # 同じ購読を取りに行く最小間隔（秒）。「強制更新」は除く
  PAGE_SIZE    = 50
  USER_AGENT   = 'Mozilla/5.0 (compatible; Metisa-feed/1.0; +RSS reader)'
  # 一部のサイト（CDNのbot対策など）は、ふつうのブラウザに見えないUser-Agentを403で断る。そのときだけ、ブラウザ相当で取り直す
  BROWSER_UA   = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36'

  # ---------- 設定・ユーザー ----------

  def config
    @config ||= JSON.parse(File.read(CONFIG_PATH, encoding: 'utf-8'))
  end

  def current_email(cgi)
    Metisa::Auth.current_email(cgi)
  end

  def script_path
    ENV.fetch('SCRIPT_NAME', '/')
  end

  def js_literal(value)
    Metisa::Http.js_literal(value)
  end

  def user_dir(email)
    File.join(DATA_DIR, 'u_' + Digest::SHA256.hexdigest(email.to_s.strip.downcase)[0, 24])
  end

  def feeds_path(email)
    File.join(user_dir(email), 'feeds.json')
  end

  def items_path(email, fid)
    File.join(user_dir(email), 'items', "#{fid}.json")
  end

  def lock_path(email)
    File.join(user_dir(email), '.lock')
  end

  def with_user_lock(email, &block)
    Metisa::Storage.with_lock(lock_path(email), &block)
  end

  def read_feeds(email)
    data = Metisa::Storage.read_json(feeds_path(email), nil)
    data.is_a?(Array) ? data : []
  end

  def write_feeds(email, feeds)
    Metisa::Storage.write_json(feeds_path(email), feeds)
  end

  def read_items(email, fid)
    data = Metisa::Storage.read_json(items_path(email, fid), nil)
    data.is_a?(Array) ? data : []
  end

  def write_items(email, fid, items)
    Metisa::Storage.write_json(items_path(email, fid), items)
  end

  # ---------- レスポンス ----------

  def send_json(cgi, obj, status = nil, cookies = nil)
    Metisa::Http.send_json(cgi, obj, status, cookies)
  end

  def send_html(cgi, body, status = nil)
    Metisa::Http.send_html(cgi, body, status)
  end

  def post_only(cgi)
    Metisa::Http.post_only(cgi)
  end

  def fail_json(cgi, message, status = 'BAD_REQUEST')
    Metisa::Http.fail_json(cgi, message, status)
  end

  # Rubyの CGI は POST のとき QUERY_STRING を読まないため、URLの ?action=... も拾う
  def requested_action(cgi)
    act = cgi['action'].to_s
    act = Array(CGI.parse(ENV['QUERY_STRING'].to_s)['action']).first.to_s if act.empty?
    act
  end

  # ---------- URL・ネットワーク（SSRF対策つき） ----------

  def allow_private?
    config['feed_allow_private'] == true   # テスト用。本番では設定しない
  end

  def private_ip?(ip)
    a = IPAddr.new(ip.to_s)
    a = a.native if a.respond_to?(:native)
    return true if a.loopback? || a.private? || a.link_local?
    return true if a.ipv4? && (IPAddr.new('0.0.0.0/8').include?(a) || IPAddr.new('100.64.0.0/10').include?(a) || IPAddr.new('169.254.0.0/16').include?(a) || IPAddr.new('224.0.0.0/4').include?(a) || IPAddr.new('240.0.0.0/4').include?(a))
    return true if a.ipv6? && (IPAddr.new('fc00::/7').include?(a) || IPAddr.new('fe80::/10').include?(a) || IPAddr.new('ff00::/8').include?(a) || a.to_s == '::')
    false
  rescue IPAddr::Error
    true
  end

  def normalize_url(raw)
    s = raw.to_s.strip
    return nil if s.empty? || s.length > 1000
    s = 'https://' + s unless s.match?(%r{\A[a-z][a-z0-9+.-]*://}i)
    s = s.sub(/\Afeed:\/\//i, 'https://')
    u = URI.parse(s)
    return nil unless %w[http https].include?(u.scheme.to_s.downcase) && !u.host.to_s.empty?
    return nil if u.userinfo
    u.fragment = nil
    u.to_s
  rescue URI::InvalidURIError
    nil
  end

  class FetchError < StandardError; end

  # 1回のHTTP取得。接続先のIPを自分で名前解決して検査し、そのIPへ接続する（DNS書き換えの抜け道を塞ぐ）
  def http_get(url, headers = {}, redirects = 4, browser = false)
    u = URI.parse(url)
    raise FetchError, 'URLが正しくありません' unless %w[http https].include?(u.scheme) && !u.host.to_s.empty?
    addrs = begin
      Addrinfo.getaddrinfo(u.hostname, u.port, nil, :STREAM).map(&:ip_address).uniq
    rescue SocketError
      raise FetchError, 'ホスト名を解決できません'
    end
    raise FetchError, 'ホスト名を解決できません' if addrs.empty?
    unless allow_private?
      raise FetchError, '内部ネットワークのアドレスには接続できません' if addrs.any? { |ip| private_ip?(ip) }
    end
    http = Net::HTTP.new(u.hostname, u.port)
    http.ipaddr = addrs.first if http.respond_to?(:ipaddr=)
    http.open_timeout = 6
    http.read_timeout = 12
    if u.scheme == 'https'
      http.use_ssl = true
      http.verify_mode = OpenSSL::SSL::VERIFY_PEER
    end
    req = Net::HTTP::Get.new(u.request_uri)
    req['User-Agent'] = browser ? BROWSER_UA : USER_AGENT
    req['Accept'] = 'application/rss+xml, application/atom+xml, application/xml, text/xml;q=0.9, text/html;q=0.7, */*;q=0.5'
    req['Accept-Language'] = 'ja,en-US;q=0.8,en;q=0.6'
    req['Accept-Encoding'] = 'gzip'
    req['Referer'] = "#{u.scheme}://#{u.host}/" if browser
    headers.each { |k, v| req[k] = v if v && !v.to_s.empty? }
    body = String.new
    res = nil
    http.start do |h|
      h.request(req) do |r|
        res = r
        if r.is_a?(Net::HTTPSuccess)
          r.read_body do |chunk|
            body << chunk
            raise FetchError, 'フィードが大きすぎます' if body.bytesize > MAX_BODY
          end
        end
      end
    end
    case res
    when Net::HTTPSuccess
      if res['content-encoding'].to_s.downcase.include?('gzip')
        begin
          body = Zlib::GzipReader.new(StringIO.new(body)).read(MAX_BODY + 1).to_s
        rescue Zlib::Error
          raise FetchError, '圧縮データを読めませんでした'
        end
        raise FetchError, 'フィードが大きすぎます' if body.bytesize > MAX_BODY
      end
      { status: 200, body: body.b, type: res['content-type'].to_s, etag: res['etag'].to_s, modified: res['last-modified'].to_s, url: url }
    when Net::HTTPNotModified
      { status: 304, body: ''.b, type: '', etag: res['etag'].to_s, modified: res['last-modified'].to_s, url: url }
    when Net::HTTPRedirection
      raise FetchError, 'リダイレクトが多すぎます' if redirects <= 0
      loc = res['location'].to_s
      raise FetchError, 'リダイレクト先が不明です' if loc.empty?
      nxt = URI.join(url, loc).to_s
      http_get(nxt, headers, redirects - 1, browser)
    when Net::HTTPForbidden, Net::HTTPNotAcceptable, Net::HTTPUnauthorized
      # ブラウザ相当のUser-Agentで1回だけ取り直す（それでも駄目なら、サイト側が機械的な取得を断っている）
      return http_get(url, headers, redirects, true) unless browser
      raise FetchError, "取得できませんでした（HTTP #{res.code}）。サイト側が自動取得を断っている可能性があります"
    else
      raise FetchError, "取得できませんでした（HTTP #{res.code}）"
    end
  rescue Timeout::Error, Errno::ECONNREFUSED, Errno::ECONNRESET, Errno::EHOSTUNREACH, Errno::ENETUNREACH, EOFError, SocketError, IOError => e
    raise FetchError, "接続できませんでした（#{e.class.to_s.split('::').last}）"
  rescue OpenSSL::SSL::SSLError
    raise FetchError, 'SSL証明書を確認できませんでした'
  rescue URI::InvalidURIError
    raise FetchError, 'URLが正しくありません'
  end

  # ---------- 文字コード・日付・HTMLの整形 ----------

  def to_utf8(bytes, content_type = '')
    b = bytes.dup.force_encoding('BINARY')
    b = b.sub(/\A\xEF\xBB\xBF/n, '')
    enc = nil
    if (m = b[0, 300].match(/<\?xml[^>]*encoding\s*=\s*["']([A-Za-z0-9_\-]+)["']/n))
      enc = m[1]
    elsif (m = content_type.to_s.match(/charset\s*=\s*"?([A-Za-z0-9_\-]+)/i))
      enc = m[1]
    end
    str = nil
    if enc && !enc.casecmp('utf-8').zero?
      begin
        str = b.dup.force_encoding(Encoding.find(enc)).encode('UTF-8', invalid: :replace, undef: :replace, replace: '?')
      rescue ArgumentError, EncodingError
        str = nil
      end
    end
    str ||= b.dup.force_encoding('UTF-8').scrub('?')
    str.sub(/\A\s*<\?xml[^>]*\?>/, '')   # 宣言は外す（REXMLに再変換させない）
  end

  def strip_ctrl(s)
    s.to_s.gsub(/[\u0000-\u0008\u000B\u000C\u000E-\u001F]/, '')
  end

  def parse_time(s)
    t = s.to_s.strip
    return nil if t.empty?
    tm = begin
      Time.iso8601(t)
    rescue ArgumentError
      begin
        Time.parse(t)
      rescue ArgumentError
        nil
      end
    end
    return nil unless tm
    now = Time.now
    tm = now if tm > now + 3600   # 未来の日付は今にする
    tm.to_i
  end

  def text_of(html, len = 160)
    t = html.to_s.gsub(/<(script|style)\b.*?<\/\1>/mi, ' ').gsub(/<[^>]*>/m, ' ')
    t = CGI.unescapeHTML(t).gsub(/[[:space:]]+/, ' ').strip
    t.length > len ? t[0, len].strip + '…' : t
  end

  ALLOWED_TAGS = %w[p br div span a ul ol li b strong i em u s del ins blockquote pre code h1 h2 h3 h4 h5 h6 img figure figcaption hr table thead tbody tfoot tr th td sub sup small mark dl dt dd].freeze
  VOID_TAGS    = %w[br hr img].freeze
  DROP_TAGS    = %w[script style iframe object embed noscript template svg math form select textarea button head title].freeze

  def safe_url(raw, base)
    Metisa::Sanitize.safe_url(raw, base)
  end

  def attr_value(attrs, name)
    Metisa::Sanitize.attr_value(attrs, name)
  end

  # 許可したタグ・属性だけを残す（スクリプトや onclick、javascript: などはすべて捨てる）
  def sanitize_html(html, base = '')
    src = html.to_s
    src = src[0, MAX_HTML * 2] if src.length > MAX_HTML * 2
    out = String.new
    stack = []
    skip = nil
    src.scan(/<!--.*?-->|<!\[CDATA\[.*?\]\]>|<\/?[a-zA-Z][^>]*>|[^<]+|</m) do |tok|
      if tok.start_with?('<!--') || tok.start_with?('<![CDATA[')
        out << CGI.escapeHTML(tok[9..-4].to_s) if tok.start_with?('<![CDATA[')
        next
      end
      m = tok.match(/\A<(\/?)([a-zA-Z][a-zA-Z0-9]*)([^>]*)>\z/m)
      unless m
        out << (tok == '<' ? '&lt;' : tok) unless skip
        next
      end
      closing = m[1] == '/'
      name = m[2].downcase
      attrs = m[3].to_s
      if skip
        if name == skip && closing
          skip = nil
        end
        next
      end
      if DROP_TAGS.include?(name)
        skip = name unless closing || attrs.end_with?('/')
        next
      end
      next unless ALLOWED_TAGS.include?(name)
      if closing
        if (i = stack.rindex(name))
          (stack.length - 1).downto(i) { |j| out << "</#{stack[j]}>" }
          stack = stack[0...i]
        end
        next
      end
      case name
      when 'a'
        href = safe_url(attr_value(attrs, 'href'), base)
        out << (href ? %(<a href="#{CGI.escapeHTML(href)}" target="_blank" rel="noopener noreferrer nofollow">) : '<a>')
        stack << 'a'
      when 'img'
        w = attr_value(attrs, 'width').to_i
        h = attr_value(attrs, 'height').to_i
        srcu = safe_url(attr_value(attrs, 'src') || attr_value(attrs, 'data-src'), base)
        next if srcu.nil? || srcu.start_with?('mailto:') || (w.positive? && w <= 2) || (h.positive? && h <= 2)
        alt = CGI.escapeHTML(CGI.unescapeHTML(attr_value(attrs, 'alt').to_s)[0, 300])
        out << %(<img src="#{CGI.escapeHTML(srcu)}" alt="#{alt}" loading="lazy" referrerpolicy="no-referrer">)
      when 'td', 'th'
        span = attr_value(attrs, 'colspan').to_i
        out << (span.between?(2, 20) ? %(<#{name} colspan="#{span}">) : "<#{name}>")
        stack << name
      else
        out << "<#{name}>"
        stack << name unless VOID_TAGS.include?(name)
      end
    end
    stack.reverse_each { |t| out << "</#{t}>" }
    out = out[0, MAX_HTML]
    out.strip
  end

  # ---------- フィードの解析（RSS 2.0 / RSS 1.0(RDF) / Atom） ----------

  def kids(el, name = nil)
    el.elements.to_a.select { |c| name.nil? || c.name == name }
  end

  def kid(el, name, prefix = nil)
    el.elements.to_a.find { |c| c.name == name && (prefix.nil? || c.prefix == prefix) }
  end

  def txt(el)
    return '' unless el
    el.texts.map(&:value).join.strip
  rescue StandardError
    ''
  end

  def inner_xml(el)
    return '' unless el
    el.children.map { |c| c.respond_to?(:value) && !c.is_a?(REXML::Element) ? c.value.to_s : c.to_s }.join
  end

  # Atom の text/html/xhtml を、HTMLとして扱える文字列にする
  def atom_text(el)
    return '' unless el
    case el.attributes['type'].to_s.downcase
    when 'xhtml' then inner_xml(kid(el, 'div') || el)
    when 'html', 'text/html' then txt(el)
    else CGI.escapeHTML(txt(el))
    end
  end

  MEDIA_EXT = /\.(mp3|m4a|aac|ogg|oga|opus|wav|flac|mp4|m4v|webm|mov)(\?|#|\z)/i

  # <enclosure>（RSS）／<link rel="enclosure">（Atom）から、音声・動画のURLを取り出す
  def media_from(url, type, base)
    u = safe_url(url, base)
    return nil if u.nil? || !u.match?(/\Ahttps?:/i)
    t = type.to_s.downcase.strip
    return nil unless t.start_with?('audio/') || t.start_with?('video/') || (t.empty? || t == 'application/octet-stream') && u.match?(MEDIA_EXT)
    kind = t.start_with?('video/') || (!t.start_with?('audio/') && u.match?(/\.(mp4|m4v|webm|mov)(\?|#|\z)/i)) ? 'video' : 'audio'
    { 'url' => u, 'type' => t[0, 60], 'kind' => kind }
  end

  # "1:02:03" / "3723" → 秒
  def parse_duration(v)
    t = v.to_s.strip
    return 0 if t.empty?
    return t.to_i if t.match?(/\A\d+\z/)
    return 0 unless t.match?(/\A\d{1,3}(:\d{1,2}){1,2}\z/)
    t.split(':').map(&:to_i).inject(0) { |a, n| a * 60 + n }
  end

  def make_item(id_src, title, link, date, author, summary_html, content_html, base, extra = {})
    title = CGI.unescapeHTML(text_of(title.to_s, 300)).strip
    link  = safe_url(link, base).to_s
    return nil if title.empty? && link.empty?
    content = sanitize_html(content_html.to_s.empty? ? summary_html : content_html, link.empty? ? base : link)
    summary = text_of(summary_html.to_s.empty? ? content_html : summary_html)
    {
      'id' => Digest::SHA1.hexdigest(id_src.to_s.empty? ? (link + title) : id_src.to_s)[0, 16],
      'title' => title.empty? ? link : title,
      'link' => link,
      'date' => date,
      'author' => text_of(author.to_s, 80),
      'summary' => summary,
      'content' => content
    }.merge(extra.reject { |_, v| v.nil? || v == 0 || v == '' })
  end

  def parse_feed(xml_text, base_url)
    doc = REXML::Document.new(xml_text)
    root = doc.root
    raise FetchError, 'RSS／Atomとして読めませんでした' unless root
    items = []
    meta = { 'title' => '', 'site' => '' }
    case root.name
    when 'rss', 'RDF'
      channel = kid(root, 'channel')
      raise FetchError, 'RSSの形式が正しくありません' unless channel
      meta['title'] = text_of(txt(kid(channel, 'title')), 200)
      meta['site']  = safe_url(txt(kid(channel, 'link')), base_url).to_s
      nodes = root.name == 'rss' ? kids(channel, 'item') : kids(root, 'item')
      nodes.first(MAX_ITEMS).each do |it|
        link = txt(kid(it, 'link'))
        guid = txt(kid(it, 'guid'))
        link = guid if link.empty? && guid.match?(/\Ahttps?:/i)
        date = parse_time(txt(kid(it, 'pubDate')).then { |v| v.empty? ? txt(kid(it, 'date', 'dc')) : v })
        author = txt(kid(it, 'creator', 'dc'))
        author = txt(kid(it, 'author')) if author.empty?
        desc = txt(kid(it, 'description'))
        full = txt(kid(it, 'encoded', 'content'))
        if (enc = kids(it, 'enclosure').find { |e| e.attributes['type'].to_s.start_with?('image/') }) && !(full + desc).include?('<img')
          desc = %(<p><img src="#{CGI.escapeHTML(enc.attributes['url'].to_s)}"></p>) + desc
        end
        media = nil
        kids(it, 'enclosure').each { |e| media ||= media_from(e.attributes['url'], e.attributes['type'], base_url) }
        cover = kid(it, 'image', 'itunes')
        extra = { 'media' => media, 'duration' => parse_duration(txt(kid(it, 'duration', 'itunes'))),
                  'cover' => cover ? safe_url(cover.attributes['href'], base_url).to_s : nil }
        it2 = make_item(guid.empty? ? link : guid, txt(kid(it, 'title')), link, date, author, desc, full, base_url, extra)
        items << it2 if it2
      end
    when 'feed'
      meta['title'] = text_of(atom_text(kid(root, 'title')), 200)
      links = kids(root, 'link')
      alt = links.find { |l| l.attributes['rel'].to_s.empty? || l.attributes['rel'] == 'alternate' }
      meta['site'] = safe_url(alt && alt.attributes['href'], base_url).to_s
      kids(root, 'entry').first(MAX_ITEMS).each do |en|
        ls = kids(en, 'link')
        l = ls.find { |x| x.attributes['rel'].to_s.empty? || x.attributes['rel'] == 'alternate' } || ls.find { |x| x.attributes['rel'] != 'enclosure' }
        link = l ? l.attributes['href'].to_s : ''
        date = parse_time(txt(kid(en, 'published')).then { |v| v.empty? ? txt(kid(en, 'updated')) : v })
        au = kid(en, 'author')
        author = au ? txt(kid(au, 'name')) : ''
        media = nil
        ls.select { |x| x.attributes['rel'] == 'enclosure' }.each { |e| media ||= media_from(e.attributes['href'], e.attributes['type'], base_url) }
        it2 = make_item(txt(kid(en, 'id')), atom_text(kid(en, 'title')), link, date, author, atom_text(kid(en, 'summary')), atom_text(kid(en, 'content')), link.empty? ? base_url : link, { 'media' => media })
        items << it2 if it2
      end
    else
      raise FetchError, 'RSS／Atomとして読めませんでした'
    end
    { meta: meta, items: items }
  rescue REXML::ParseException, REXML::UndefinedNamespaceException
    raise FetchError, 'RSS／Atomとして読めませんでした（XMLの形式が正しくありません）'
  end

  def looks_like_feed?(text)
    text[0, 2000].to_s.match?(/<(rss|feed|rdf:RDF)\b/i)
  end

  # HTMLページの <link rel="alternate" type="application/rss+xml"> から、フィードのURLを探す
  def discover_feed_url(html, base)
    cands = []
    html.to_s.scan(/<link\b[^>]*>/i) do |tag|
      rel = attr_value(tag, 'rel').to_s.downcase
      type = attr_value(tag, 'type').to_s.downcase
      href = attr_value(tag, 'href')
      next unless href && rel.split.include?('alternate') && type.match?(%r{application/(rss|atom)\+xml|application/xml|text/xml})
      begin
        cands << URI.join(base, CGI.unescapeHTML(href)).to_s
      rescue URI::Error
        next
      end
    end
    cands.first
  end

  # URLからフィードを取得して解析する。HTMLなら自動検出して1回だけたどる
  def fetch_and_parse(url, cond = {})
    res = http_get(url, cond)
    return { not_modified: true, res: res } if res[:status] == 304
    text = to_utf8(res[:body], res[:type])
    unless looks_like_feed?(text)
      found = discover_feed_url(text, res[:url])
      raise FetchError, 'フィードを見つけられませんでした（RSS／AtomのURLを入力してください）' unless found && found != url
      return fetch_and_parse(found, {}).merge(url: found)
    end
    parsed = parse_feed(text, res[:url])
    parsed.merge(res: res, url: url)
  end

  # ---------- 購読の操作 ----------

  def new_feed_id
    SecureRandom.hex(6)
  end

  def clean_text(s, len)
    CGI.unescapeHTML(s.to_s).gsub(/[[:cntrl:]<>]/, ' ').gsub(/[[:space:]]+/, ' ').strip[0, len]
  end

  def clean_folder(s)
    clean_text(s, 40)
  end

  # 取得した記事を、既存の記事（既読・スター）とまとめて保存する。新しい記事の数を返す
  def merge_items(email, fid, fresh, first_time)
    existing = read_items(email, fid)
    by_id = existing.each_with_object({}) { |it, h| h[it['id']] = it }
    now = Time.now.to_i
    added = 0
    fresh.each do |it|
      if (old = by_id[it['id']])
        it['read'] = old['read']
        it['star'] = old['star']
        it['date'] ||= old['date']
        it['fetched'] = old['fetched']
      else
        it['read'] = false
        it['star'] = false
        it['fetched'] = now
        added += 1
      end
      by_id[it['id']] = it
    end
    all = by_id.values
    all.each { |it| it['date'] ||= it['fetched'] || now }
    all.sort_by! { |it| [-it['date'].to_i, it['id']] }
    keep = all.first(MAX_ITEMS) + all.drop(MAX_ITEMS).select { |it| it['star'] }
    write_items(email, fid, keep)
    first_time ? 0 : added
  end

  def feed_json(f, unread)
    { id: f['id'], url: f['url'], title: f['title'], site: f['site'].to_s, folder: f['folder'].to_s,
      last_fetch: f['last_fetch'].to_i, error: f['error'].to_s, unread: unread }
  end

  def unread_counts(email, feeds)
    feeds.each_with_object({}) do |f, h|
      h[f['id']] = read_items(email, f['id']).count { |it| !it['read'] }
    end
  end

  def handle_list(cgi, email)
    feeds = read_feeds(email)
    counts = unread_counts(email, feeds)
    stars = feeds.sum { |f| read_items(email, f['id']).count { |it| it['star'] } }
    send_json(cgi, { ok: true, feeds: feeds.map { |f| feed_json(f, counts[f['id']]) }, stars: stars })
  end

  def handle_add(cgi, email)
    return unless post_only(cgi)
    url = normalize_url(cgi['url'])
    return fail_json(cgi, 'URLを入力してください（https://… の形式）') unless url
    folder = clean_folder(cgi['folder'])
    feeds = read_feeds(email)
    return fail_json(cgi, "購読は#{MAX_FEEDS}件までです") if feeds.length >= MAX_FEEDS
    parsed = fetch_and_parse(url)
    final_url = parsed[:url] || url
    f = nil
    added = 0
    with_user_lock(email) do
      feeds = read_feeds(email)
      dup = feeds.find { |x| x['url'] == final_url || x['url'] == url }
      return fail_json(cgi, "すでに登録されています：#{dup['title']}") if dup
      f = { 'id' => new_feed_id, 'url' => final_url, 'title' => clean_text(parsed[:meta]['title'], 120).then { |t| t.empty? ? (URI.parse(final_url).host.to_s) : t },
            'site' => parsed[:meta]['site'], 'folder' => folder, 'added' => Time.now.to_i,
            'last_fetch' => Time.now.to_i, 'etag' => parsed[:res][:etag], 'modified' => parsed[:res][:modified], 'error' => '' }
      merge_items(email, f['id'], parsed[:items], true)
      feeds << f
      write_feeds(email, feeds)
      added = parsed[:items].length
    end
    send_json(cgi, { ok: true, feed: feed_json(f, read_items(email, f['id']).count { |it| !it['read'] }), count: added })
  rescue FetchError => e
    fail_json(cgi, e.message)
  end

  # 1つの購読を取りに行く（画面から1件ずつ呼ばれる）
  def handle_refresh(cgi, email)
    return unless post_only(cgi)
    fid = cgi['id'].to_s
    return fail_json(cgi, 'IDが正しくありません') unless fid.match?(ID_RE)
    force = cgi['force'].to_s == '1'
    feeds = read_feeds(email)
    f = feeds.find { |x| x['id'] == fid }
    return fail_json(cgi, '購読が見つかりません', 'NOT_FOUND') unless f
    if !force && Time.now.to_i - f['last_fetch'].to_i < MIN_REFRESH
      return send_json(cgi, { ok: true, skipped: true, new: 0, feed: feed_json(f, read_items(email, fid).count { |it| !it['read'] }) })
    end
    new_count = 0
    err = ''
    begin
      parsed = fetch_and_parse(f['url'], force ? {} : { 'If-None-Match' => f['etag'], 'If-Modified-Since' => f['modified'] })
      with_user_lock(email) do
        feeds = read_feeds(email)
        f = feeds.find { |x| x['id'] == fid }
        return fail_json(cgi, '購読が見つかりません', 'NOT_FOUND') unless f
        f['last_fetch'] = Time.now.to_i
        f['error'] = ''
        unless parsed[:not_modified]
          new_count = merge_items(email, fid, parsed[:items], false)
          f['etag'] = parsed[:res][:etag]
          f['modified'] = parsed[:res][:modified]
          f['site'] = parsed[:meta]['site'] if f['site'].to_s.empty?
        end
        write_feeds(email, feeds)
      end
    rescue FetchError => e
      err = e.message
      with_user_lock(email) do
        feeds = read_feeds(email)
        if (g = feeds.find { |x| x['id'] == fid })
          g['last_fetch'] = Time.now.to_i
          g['error'] = err
          write_feeds(email, feeds)
          f = g
        end
      end
    end
    send_json(cgi, { ok: err.empty?, error: err, new: new_count, feed: feed_json(f, read_items(email, fid).count { |it| !it['read'] }) })
  end

  def handle_update(cgi, email)
    return unless post_only(cgi)
    fid = cgi['id'].to_s
    with_user_lock(email) do
      feeds = read_feeds(email)
      f = feeds.find { |x| x['id'] == fid }
      return fail_json(cgi, '購読が見つかりません', 'NOT_FOUND') unless f
      if cgi.params.key?('title')
        t = clean_text(cgi['title'], 120)
        f['title'] = t unless t.empty?
      end
      f['folder'] = clean_folder(cgi['folder']) if cgi.params.key?('folder')
      write_feeds(email, feeds)
    end
    send_json(cgi, { ok: true })
  end

  def handle_rename_folder(cgi, email)
    return unless post_only(cgi)
    from = clean_folder(cgi['from'])
    to = clean_folder(cgi['to'])
    with_user_lock(email) do
      feeds = read_feeds(email)
      feeds.each { |f| f['folder'] = to if f['folder'].to_s == from }
      write_feeds(email, feeds)
    end
    send_json(cgi, { ok: true })
  end

  def handle_delete(cgi, email)
    return unless post_only(cgi)
    fid = cgi['id'].to_s
    return fail_json(cgi, 'IDが正しくありません') unless fid.match?(ID_RE)
    with_user_lock(email) do
      feeds = read_feeds(email)
      write_feeds(email, feeds.reject { |x| x['id'] == fid })
      File.delete(items_path(email, fid)) if File.file?(items_path(email, fid))
    end
    send_json(cgi, { ok: true })
  end

  # 複数の購読をまとめて解除する。only_errors=1 のときは、いまエラーになっているものだけを対象にする（誤削除の防止）
  def handle_delete_many(cgi, email)
    return unless post_only(cgi)
    ids = cgi['ids'].to_s.split(',').map(&:strip).select { |x| x.match?(ID_RE) }.uniq.first(MAX_FEEDS)
    return fail_json(cgi, '対象がありません') if ids.empty?
    only_errors = cgi['only_errors'].to_s == '1'
    removed = []
    with_user_lock(email) do
      feeds = read_feeds(email)
      keep = []
      feeds.each do |f|
        if ids.include?(f['id']) && (!only_errors || !f['error'].to_s.empty?)
          removed << f['id']
          File.delete(items_path(email, f['id'])) if File.file?(items_path(email, f['id']))
        else
          keep << f
        end
      end
      write_feeds(email, keep) unless removed.empty?
    end
    send_json(cgi, { ok: true, removed: removed })
  end

  # 記事の一覧。scope = all / unread / star / feed:<id> / folder:<名前>
  def scoped_feeds(feeds, scope)
    case scope
    when /\Afeed:([a-f0-9]{12})\z/ then feeds.select { |f| f['id'] == Regexp.last_match(1) }
    when /\Afolder:(.*)\z/m then feeds.select { |f| f['folder'].to_s == clean_folder(Regexp.last_match(1)) }
    else feeds
    end
  end

  def handle_items(cgi, email)
    scope = cgi['scope'].to_s
    scope = 'all' if scope.empty?
    only_unread = scope == 'unread' || cgi['unread'].to_s == '1'
    only_star = scope == 'star'
    only_media = scope == 'media'
    q = cgi['q'].to_s.strip.downcase
    offset = [cgi['offset'].to_i, 0].max
    feeds = scoped_feeds(read_feeds(email), scope)
    rows = []
    feeds.each do |f|
      read_items(email, f['id']).each do |it|
        next if only_unread && it['read']
        next if only_star && !it['star']
        next if only_media && !it['media']
        next if !q.empty? && !(it['title'].to_s + ' ' + it['summary'].to_s).downcase.include?(q)
        rows << [f, it]
      end
    end
    rows.sort_by! { |f, it| [-it['date'].to_i, f['id'], it['id']] }
    page = rows[offset, PAGE_SIZE] || []
    send_json(cgi, { ok: true, total: rows.length, offset: offset,
                     items: page.map { |f, it| { feed: f['id'], feed_title: f['title'], id: it['id'], title: it['title'], link: it['link'],
                                                 date: it['date'].to_i, author: it['author'].to_s, summary: it['summary'].to_s, read: !!it['read'], star: !!it['star'],
                                                 media: it['media'] ? it['media']['kind'] : nil, duration: it['duration'].to_i } } })
  end

  def handle_item(cgi, email)
    fid = cgi['feed'].to_s
    iid = cgi['id'].to_s
    return fail_json(cgi, 'IDが正しくありません') unless fid.match?(ID_RE) && iid.match?(/\A[a-f0-9]{16}\z/)
    it = read_items(email, fid).find { |x| x['id'] == iid }
    return fail_json(cgi, '記事が見つかりません', 'NOT_FOUND') unless it
    send_json(cgi, { ok: true, item: { feed: fid, id: iid, title: it['title'], link: it['link'], date: it['date'].to_i, author: it['author'].to_s,
                                       content: it['content'].to_s, read: !!it['read'], star: !!it['star'],
                                       media: it['media'], duration: it['duration'].to_i, cover: it['cover'].to_s } })
  end

  # 既読・スターの変更。items は "feedID:記事ID" をカンマ区切りで複数渡せる
  def handle_mark(cgi, email)
    return unless post_only(cgi)
    refs = cgi['items'].to_s.split(',').first(500).map { |s| s.split(':') }.select { |a, b| a.to_s.match?(ID_RE) && b.to_s.match?(/\A[a-f0-9]{16}\z/) }
    return fail_json(cgi, '対象がありません') if refs.empty?
    read = cgi.params.key?('read') ? cgi['read'].to_s == '1' : nil
    star = cgi.params.key?('star') ? cgi['star'].to_s == '1' : nil
    with_user_lock(email) do
      refs.group_by(&:first).each do |fid, list|
        items = read_items(email, fid)
        ids = list.map(&:last)
        changed = false
        items.each do |it|
          next unless ids.include?(it['id'])
          it['read'] = read unless read.nil?
          it['star'] = star unless star.nil?
          changed = true
        end
        write_items(email, fid, items) if changed
      end
    end
    send_json(cgi, { ok: true })
  end

  def handle_markall(cgi, email)
    return unless post_only(cgi)
    scope = cgi['scope'].to_s
    feeds = scoped_feeds(read_feeds(email), scope)
    n = 0
    with_user_lock(email) do
      feeds.each do |f|
        items = read_items(email, f['id'])
        ch = false
        items.each { |it| (it['read'] = true; ch = true; n += 1) unless it['read'] }
        write_items(email, f['id'], items) if ch
      end
    end
    send_json(cgi, { ok: true, marked: n })
  end

  # ---------- OPML ----------

  def handle_opml_export(cgi, email)
    feeds = read_feeds(email)
    x = String.new
    x << %(<?xml version="1.0" encoding="UTF-8"?>\n<opml version="2.0">\n  <head><title>Metisa Feed</title></head>\n  <body>\n)
    feeds.group_by { |f| f['folder'].to_s }.sort_by { |k, _| k }.each do |folder, list|
      pad = folder.empty? ? '    ' : '      '
      x << %(    <outline text="#{CGI.escapeHTML(folder)}" title="#{CGI.escapeHTML(folder)}">\n) unless folder.empty?
      list.each do |f|
        x << %(#{pad}<outline type="rss" text="#{CGI.escapeHTML(f['title'])}" title="#{CGI.escapeHTML(f['title'])}" xmlUrl="#{CGI.escapeHTML(f['url'])}"#{f['site'].to_s.empty? ? '' : %( htmlUrl="#{CGI.escapeHTML(f['site'])}")}/>\n)
      end
      x << "    </outline>\n" unless folder.empty?
    end
    x << "  </body>\n</opml>\n"
    cgi.out('type' => 'text/x-opml; charset=utf-8', 'Content-Disposition' => 'attachment; filename="metisa-feeds.opml"', 'Cache-Control' => 'no-store') { x }
  end

  def collect_outlines(el, folder, acc)
    el.elements.each('outline') do |o|
      url = o.attributes['xmlUrl'].to_s.strip
      title = (o.attributes['title'] || o.attributes['text']).to_s
      if url.empty?
        collect_outlines(o, clean_folder(title), acc)
      else
        acc << { url: url, title: title, folder: folder }
      end
    end
  end

  def handle_opml_import(cgi, email)
    return unless post_only(cgi)
    text = to_utf8(cgi['opml'].to_s.b[0, 2_000_000], '')
    list = []
    begin
      doc = REXML::Document.new(text)
      body = doc.root && doc.root.elements['body']
      return fail_json(cgi, 'OPMLとして読めませんでした') unless body
      collect_outlines(body, '', list)
    rescue REXML::ParseException
      return fail_json(cgi, 'OPMLとして読めませんでした')
    end
    added = 0
    skipped = 0
    with_user_lock(email) do
      feeds = read_feeds(email)
      list.each do |o|
        url = normalize_url(o[:url])
        if url.nil? || feeds.any? { |f| f['url'] == url } || feeds.length >= MAX_FEEDS
          skipped += 1
          next
        end
        title = clean_text(o[:title], 120)
        feeds << { 'id' => new_feed_id, 'url' => url, 'title' => title.empty? ? (URI.parse(url).host.to_s) : title, 'site' => '',
                   'folder' => o[:folder].to_s, 'added' => Time.now.to_i, 'last_fetch' => 0, 'etag' => '', 'modified' => '', 'error' => '' }
        added += 1
      end
      write_feeds(email, feeds)
    end
    send_json(cgi, { ok: true, added: added, skipped: skipped })
  end

  # ---------- ディスパッチ ----------

  API = %w[list items item add refresh update rename_folder delete mark markall opml_import opml_export delete_many].freeze

  def dispatch(cgi)
    action = requested_action(cgi)
    email = current_email(cgi)
    if API.include?(action)
      return send_json(cgi, { ok: false, error: 'login required' }, 'AUTH_REQUIRED') unless email
      case action
      when 'list'          then handle_list(cgi, email)
      when 'items'         then handle_items(cgi, email)
      when 'item'          then handle_item(cgi, email)
      when 'add'           then handle_add(cgi, email)
      when 'refresh'       then handle_refresh(cgi, email)
      when 'update'        then handle_update(cgi, email)
      when 'rename_folder' then handle_rename_folder(cgi, email)
      when 'delete'        then handle_delete(cgi, email)
      when 'delete_many'   then handle_delete_many(cgi, email)
      when 'mark'          then handle_mark(cgi, email)
      when 'markall'       then handle_markall(cgi, email)
      when 'opml_import'   then handle_opml_import(cgi, email)
      when 'opml_export'   then handle_opml_export(cgi, email)
      end
    elsif email
      send_html(cgi, PAGE.sub('{{SCRIPT_JS}}') { js_literal(script_path) })
    else
      send_html(cgi, LOGIN_PAGE.sub('{{LOGIN_URL}}') { CGI.escapeHTML(script_path + '?action=login') })
    end
  rescue StandardError => e
    warn "[feed] #{e.class}: #{e.message}\n#{e.backtrace.first(4).join("\n")}"
    send_json(cgi, { ok: false, error: 'サーバーでエラーが発生しました' }, 'SERVER_ERROR')
  end

  LOGIN_PAGE = <<~'HTML'
  <!DOCTYPE html>
  <html lang="ja">
  <head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>Feed - ログイン</title>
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
    <h1>Feed</h1>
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
  <title>Feed</title>
  <style>
    * { box-sizing: border-box; }
    [hidden] { display: none !important; }
    html, body { height: 100%; }
    body { margin: 0; display: flex; flex-direction: column; font-family: -apple-system, "Hiragino Sans", "Noto Sans JP", sans-serif; background: var(--m-page,#f2f3f5); color: #222; }
    button { font: inherit; cursor: pointer; }
    .layout { flex: 1; min-height: 0; display: flex; position: relative; }

    /* 左：購読の一覧 */
    #sidebar { flex: none; width: 260px; background: var(--m-surface,#fff); border-right: 1px solid var(--m-line,#ddd); display: flex; flex-direction: column; min-height: 0; }
    body.side-closed #sidebar { display: none; }
    .side-head { padding: 10px; border-bottom: 1px solid var(--m-line,#eee); }
    .side-head input { width: 100%; box-sizing: border-box; font: inherit; font-size: 14px; padding: 6px 9px; border: 1px solid #bbb; border-radius: 4px; }
    #tree { flex: 1; overflow-y: auto; padding: 6px 0; }
    .fold .ftog { flex: none; width: 18px; padding: 0; font-size: 11px; color: #8a919c; cursor: pointer; }
    .nv { display: flex; align-items: center; gap: 8px; width: 100%; padding: 7px 12px; border: 0; background: transparent; text-align: left; font-size: 14px; color: inherit; }
    .nv:hover { background: var(--m-page,#f3f6fd); }
    .nv.active { background: var(--m-ac-bg,#e3ecff); font-weight: bold; }
    .nv .ic { flex: none; width: 22px; height: 22px; border-radius: 5px; background: #e8eaee; color: #555; font-size: 12px; font-weight: bold; display: grid; place-items: center; }
    .nv .nm { flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .nv .cnt { flex: none; font-size: 11px; color: #fff; background: var(--m-ac,#2f6fed); border-radius: 9px; padding: 1px 7px; }
    .nv .err { flex: none; color: #b3261e; font-size: 13px; }
    .nv-err .ic { background: #fbe0dd; color: #b3261e; }
    .nv-err .cnt { background: #b3261e; }
    .errtools { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; margin: 0 0 12px; padding-bottom: 12px; border-bottom: 1px solid var(--m-line,#e5e7eb); }
    .errtools label { flex: 1; font-size: 14px; }
    .errtools button { font-size: 13px; padding: 5px 12px; border: 1px solid #bbb; border-radius: 4px; background: #fafafa; }
    .errtools button.danger { color: #fff; background: #b3261e; border-color: #b3261e; }
    .errlist { list-style: none; margin: 0; padding: 0; }
    .errlist li { padding: 10px 0; border-bottom: 1px solid var(--m-line,#eee); }
    .errlist .en { font-weight: bold; margin-left: 6px; }
    .errlist .eu { margin: 2px 0 0 24px; font-size: 12px; color: #888; overflow-wrap: anywhere; }
    .errlist .ee { margin: 2px 0 0 24px; font-size: 13px; color: #b3261e; }
    .fold { display: flex; align-items: center; gap: 4px; padding: 10px 12px 4px; font-size: 12px; color: #6b7280; font-weight: bold; }
    .fold button { border: 0; background: transparent; color: inherit; font-size: 12px; font-weight: bold; padding: 0; text-align: left; flex: 1; }
    .fold .cnt { font-weight: normal; }
    .nv.sub { padding-left: 22px; }
    .side-foot { flex: none; padding: 8px 10px; border-top: 1px solid var(--m-line,#eee); display: flex; gap: 6px; flex-wrap: wrap; }
    .side-foot button { font-size: 12px; padding: 4px 8px; border: 1px solid #bbb; border-radius: 4px; background: #fafafa; }
    .side-foot button:hover { background: #eee; }

    /* 中：記事の一覧 */
    #listpane { flex: none; width: 380px; display: flex; flex-direction: column; min-height: 0; border-right: 1px solid var(--m-line,#ddd); background: var(--m-surface,#fff); }
    .lbar { flex: none; display: flex; align-items: center; gap: 6px; padding: 8px 10px; border-bottom: 1px solid var(--m-line,#eee); }
    .lbar .ttl { flex: 1; min-width: 0; font-weight: bold; font-size: 15px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .lbar button { font-size: 13px; padding: 4px 9px; border: 1px solid #bbb; border-radius: 4px; background: #fafafa; }
    .lbar button:hover { background: #eee; }
    .lbar button.on { background: var(--m-ac-bg,#e3ecff); border-color: var(--m-ac,#2f6fed); color: var(--m-ac-tx,#1a4fc4); }
    .lsearch { flex: none; padding: 6px 10px; border-bottom: 1px solid var(--m-line,#eee); }
    .lsearch input { width: 100%; font: inherit; font-size: 14px; padding: 6px 9px; border: 1px solid #bbb; border-radius: 4px; }
    #items { flex: 1; overflow-y: auto; list-style: none; margin: 0; padding: 0; }
    .it { display: block; width: 100%; text-align: left; border: 0; border-bottom: 1px solid var(--m-line,#eee); background: transparent; padding: 10px 12px 10px 14px; position: relative; }
    .it:hover { background: var(--m-page,#f3f6fd); }
    .it.active { background: var(--m-ac-bg,#e3ecff); }
    .it .t { display: block; font-size: 14px; font-weight: bold; line-height: 1.4; }
    .it.read .t { font-weight: normal; color: #6b7280; }
    .it.unread::before { content: ''; position: absolute; left: 4px; top: 16px; width: 6px; height: 6px; border-radius: 50%; background: var(--m-ac,#2f6fed); }
    .it .m { display: flex; gap: 8px; margin-top: 3px; font-size: 11px; color: #888; }
    .it .m .fn { flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .it .s { display: -webkit-box; -webkit-line-clamp: 2; -webkit-box-orient: vertical; overflow: hidden; margin-top: 3px; font-size: 12px; color: #6b7280; line-height: 1.45; }
    .it .st { color: #e0a100; }
    .empty { padding: 18px 14px; color: #888; font-size: 13px; line-height: 1.7; }
    #more { margin: 10px auto; display: block; padding: 6px 16px; border: 1px solid #bbb; border-radius: 4px; background: #fafafa; }

    /* 右：記事 */
    #reader { flex: 1; min-width: 0; min-height: 0; display: flex; flex-direction: column; background: var(--m-surface,#fff); position: relative; }
    /* 前の記事／次の記事：画面の中段（左右の端）に固定。記事をスクロールしても動かない（スクロールするのは #article の中だけ） */
    .rnav { position: absolute; top: 50%; transform: translateY(-50%); z-index: 5; width: 38px; height: 64px; padding: 0; border: 0; border-radius: 10px;
      background: rgba(30,34,40,.35); color: #fff; font-size: 26px; line-height: 1; cursor: pointer; opacity: .55; transition: opacity .15s, background .15s; -webkit-tap-highlight-color: transparent; }
    .rnav:hover, .rnav:focus-visible { opacity: 1; background: rgba(30,34,40,.65); }
    .rnav:disabled { display: none; }
    .rnav[hidden] { display: none; }
    #prevNav { left: 6px; } #nextNav { right: 6px; }
    .rbar { flex: none; display: flex; align-items: center; gap: 6px; padding: 8px 14px; border-bottom: 1px solid var(--m-line,#eee); flex-wrap: wrap; }
    .rbar button, .rbar a.btn { font-size: 13px; padding: 4px 10px; border: 1px solid #bbb; border-radius: 4px; background: #fafafa; color: #222; text-decoration: none; }
    .rbar button:hover, .rbar a.btn:hover { background: #eee; }
    .rbar .primary { background: var(--m-ac,#2f6fed); color: #fff; border-color: var(--m-ac,#2f6fed); }
    .rbar .primary:hover { background: var(--m-ac-dk,#2a62d4); }
    .rbar button.on { background: var(--m-ac-bg,#e3ecff); border-color: var(--m-ac,#2f6fed); color: var(--m-ac-tx,#1a4fc4); }
    .rbar .back { display: none; }
    #article { flex: 1; overflow-y: auto; padding: 22px clamp(16px, 4vw, 48px) 60px; }
    #article .inner { max-width: 760px; margin: 0 auto; }
    #article h1 { font-size: 1.6em; line-height: 1.35; margin: 0 0 8px; }
    #article h1 a { color: inherit; text-decoration: none; }
    #article h1 a:hover { text-decoration: underline; }
    #article .meta { color: #6b7280; font-size: 13px; margin-bottom: 22px; }
    #article .body { line-height: 1.85; font-size: 16px; overflow-wrap: anywhere; }
    #article .body img { max-width: 100%; height: auto; border-radius: 4px; }
    #article .body a { color: var(--m-ac-tx,#1a5fd1); }
    #article .body pre { background: #f4f5f7; padding: 10px 12px; border-radius: 4px; overflow-x: auto; }
    #article .body code { background: #f1f2f4; padding: 1px 4px; border-radius: 3px; font-size: .92em; }
    #article .body pre code { background: transparent; padding: 0; }
    #article .body blockquote { margin: 1em 0; padding: 2px 14px; border-left: 4px solid #d5dbe6; color: #555; }
    #article .body table { border-collapse: collapse; max-width: 100%; display: block; overflow-x: auto; }
    #article .body th, #article .body td { border: 1px solid #ccd; padding: 4px 8px; }
    .welcome { color: #888; text-align: center; margin-top: 18vh; line-height: 2; }

    /* 再生 */
    #player { flex: none; display: none; align-items: center; gap: 8px; padding: 6px 12px; background: var(--m-surface,#fff); border-top: 1px solid var(--m-line,#ddd); box-shadow: 0 -2px 8px rgba(0,0,0,.06); z-index: 15; }
    body.playing #player { display: flex; }
    #player .pt { flex: 0 1 260px; min-width: 0; font-size: 13px; font-weight: bold; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; border: 0; background: transparent; text-align: left; padding: 0; color: inherit; }
    #player .pt small { display: block; font-weight: normal; color: #888; font-size: 11px; }
    #player audio { flex: 1; min-width: 120px; height: 36px; }
    #player button, #player select { font: inherit; font-size: 12px; padding: 4px 8px; border: 1px solid #bbb; border-radius: 4px; background: #fafafa; }
    #player button:hover { background: #eee; }
    .autoTgl { font: inherit; font-size: 12px; padding: 4px 10px; border: 1px solid #bbb; border-radius: 14px; background: #fafafa; color: #666; cursor: pointer; }
    .autoTgl.on { background: var(--m-ac,#2f6fed); border-color: var(--m-ac,#2f6fed); color: #fff; }
    #player button.autoTgl.on:hover { background: var(--m-ac-dk,#2a62d4); }
    .pl { margin: 0 0 20px; padding: 12px 14px; border: 1px solid var(--m-line,#e0e3e8); border-radius: 8px; background: var(--m-page,#f7f8fa); display: flex; align-items: center; gap: 12px; flex-wrap: wrap; }
    .pl img.cv { width: 64px; height: 64px; border-radius: 6px; object-fit: cover; }
    .pl .play { padding: 8px 18px; border-radius: 20px; border: 0; background: var(--m-ac,#2f6fed); color: #fff; font-size: 14px; font-weight: bold; }
    .pl .play:hover { background: var(--m-ac-dk,#2a62d4); }
    .pl .info { font-size: 12px; color: #6b7280; }
    .pl video { width: 100%; max-height: 60vh; background: #000; border-radius: 6px; }
    .it .mk { color: var(--m-ac,#2f6fed); }

    /* ダイアログ */
    #dlg { position: fixed; inset: 0; z-index: 200; background: rgba(0,0,0,.35); display: flex; align-items: center; justify-content: center; padding: 16px; }
    #dlg .box { background: var(--m-surface,#fff); width: 100%; max-width: 460px; border-radius: 8px; padding: 20px 22px; box-shadow: 0 10px 40px rgba(0,0,0,.25); }
    #dlg h2 { margin: 0 0 12px; font-size: 17px; }
    #dlg label { display: block; margin: 10px 0 4px; font-size: 12px; color: #667; }
    #dlg input[type=text], #dlg input[type=url], #dlg textarea { width: 100%; font: inherit; font-size: 15px; padding: 7px 9px; border: 1px solid #bbb; border-radius: 4px; }
    #dlg .acts { display: flex; justify-content: flex-end; gap: 8px; margin-top: 16px; align-items: center; }
    #dlg .acts .msg { flex: 1; font-size: 12px; color: #b3261e; }
    #dlg .acts button { padding: 6px 14px; border: 1px solid #bbb; border-radius: 4px; background: #fafafa; }
    #dlg .acts .primary { background: var(--m-ac,#2f6fed); border-color: var(--m-ac,#2f6fed); color: #fff; }
    #dlg .acts button:disabled { opacity: .5; cursor: default; }
    #dlg .hint { font-size: 12px; color: #888; margin-top: 6px; line-height: 1.6; }


    @media (max-width: 900px) {
      #listpane { width: 320px; }
    }
    @media (max-width: 720px) {
      #sidebar { position: absolute; z-index: 20; top: 0; bottom: 0; left: 0; width: 82%; max-width: 320px; box-shadow: 4px 0 16px rgba(0,0,0,.2); }
      #listpane { width: 100%; border-right: 0; }
      #player { flex-wrap: wrap; } #player .pt { flex: 1 1 100%; } #player audio { flex: 1 1 100%; order: 3; }
      #reader { position: absolute; inset: 0; z-index: 10; display: none; }
      body.reading #reader { display: flex; }
      .rbar .back { display: inline-block; }
    }
  </style>
  </head>
  <body class="side-open">
  <div class="layout">
    <aside id="sidebar">
      <div class="side-head"><input id="filter" type="search" placeholder="購読名で絞り込み"></div>
      <div id="tree"></div>
      <div class="side-foot">
        <button id="addBtn" title="RSS／AtomのURLを登録する">＋ 購読を追加</button>
        <button id="opmlBtn" title="OPMLの読み込み・書き出し">OPML</button>
      </div>
    </aside>
    <section id="listpane">
      <div class="lbar">
        <span class="ttl" id="ltitle">すべて</span>
        <button id="unreadBtn" title="未読の記事だけを表示（u）">未読のみ</button>
        <button id="refreshBtn" title="購読を更新（r）">更新</button>
        <button id="readAllBtn" title="このビューの記事をすべて既読にする">すべて既読</button>
        <button id="moreBtn" title="このビューのメニュー" aria-haspopup="true">⋯</button>
      </div>
      <div class="lsearch"><input type="search" id="q" placeholder="タイトル・本文の冒頭を検索" maxlength="100"></div>
      <ul id="items"></ul>
    </section>
    <section id="reader">
      <div class="rbar">
        <button class="back" id="backBtn">← 一覧</button>
        <a class="btn primary" id="openLink" target="_blank" rel="noopener noreferrer" hidden>元の記事を開く ↗</a>
        <button id="starBtn" title="スター（s）" hidden>☆ スター</button>
        <button id="readBtn" title="既読・未読を切り替え（m）" hidden>未読にする</button>
      </div>
      <div id="article"><div class="welcome">記事を選ぶと、ここに表示されます。<br><small>j / k：次・前の記事　s：スター　m：既読／未読　r：更新　o：元の記事</small></div></div>
      <button type="button" class="rnav" id="prevNav" title="前の記事（k）" aria-label="前の記事" hidden>‹</button>
      <button type="button" class="rnav" id="nextNav" title="次の記事（j）" aria-label="次の記事" hidden>›</button>
    </section>
  </div>
  <div id="player">
    <button class="pt" id="plTitle" title="この記事を開く"></button>
    <button id="plBack" title="15秒戻る">−15</button>
    <button id="plFwd" title="30秒進む">+30</button>
    <select id="plRate" title="再生速度" aria-label="再生速度"><option value="0.75">0.75x</option><option value="1" selected>1x</option><option value="1.25">1.25x</option><option value="1.5">1.5x</option><option value="1.75">1.75x</option><option value="2">2x</option></select>
    <audio id="plAudio" controls preload="none"></audio>
    <button id="plAuto" class="autoTgl" type="button" title="音声・動画を続けて再生する"></button>
    <button id="plClose" title="閉じる（停止）" aria-label="閉じる">✕</button>
  </div>
  <div id="dlg" hidden></div>
  <script>
  (() => {
    const ep = {{SCRIPT_JS}};
    const $ = id => document.getElementById(id);
    const state = { feeds: [], stars: 0, scope: 'all', items: [], total: 0, cur: null, onlyUnread: true, q: '', loading: false };   // 既定は「未読のみ」（切り替えは保存する）
    try { if (localStorage.getItem('feed_unread_only') === '0') state.onlyUnread = false; } catch (_) {}
    function toast(m, err) { window.MetisaUI.toast(m, err); }   // 共通（lib/ui.rb）
    async function api(action, params, post) {
      const body = new URLSearchParams(params || {});
      let r;
      if (post) r = await fetch(ep + '?action=' + action, { method: 'POST', body, credentials: 'same-origin' });
      else r = await fetch(ep + '?action=' + action + '&' + body.toString(), { credentials: 'same-origin' });
      if (r.status === 401 || r.status === 403) { location.reload(); throw new Error('login'); }
      let j; try { j = await r.json(); } catch (e) { throw new Error('サーバーの応答を読めませんでした'); }
      return j;
    }
    const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
    function fmtDate(sec, full) {
      if (!sec) return '';
      const d = new Date(sec * 1000), n = new Date(), p = v => String(v).padStart(2, '0');
      const hm = p(d.getHours()) + ':' + p(d.getMinutes());
      if (full) return d.getFullYear() + '/' + (d.getMonth() + 1) + '/' + d.getDate() + ' ' + hm;
      if (d.toDateString() === n.toDateString()) return hm;
      if (d.getFullYear() === n.getFullYear()) return (d.getMonth() + 1) + '/' + d.getDate() + ' ' + hm;
      return d.getFullYear() + '/' + (d.getMonth() + 1) + '/' + d.getDate();
    }
    function fmtDur(sec) {
      sec = Math.round(sec); const h = Math.floor(sec / 3600), m = Math.floor(sec % 3600 / 60), s = sec % 60, p = v => String(v).padStart(2, '0');
      return h ? h + ':' + p(m) + ':' + p(s) : m + ':' + p(s);
    }
    const feedById = id => state.feeds.find(f => f.id === id);
    const totalUnread = () => state.feeds.reduce((a, f) => a + f.unread, 0);
    const folders = () => [...new Set(state.feeds.map(f => f.folder).filter(Boolean))].sort((a, b) => a.localeCompare(b, 'ja'));

    // ---------- 左：購読の一覧 ----------
    function navBtn(scope, icon, name, cnt, extra) {
      const b = document.createElement('button');
      b.type = 'button'; b.className = 'nv' + (extra || '') + (state.scope === scope ? ' active' : ''); b.dataset.scope = scope;
      b.innerHTML = '<span class="ic">' + esc(icon) + '</span><span class="nm">' + esc(name) + '</span>';
      if (cnt > 0) b.insertAdjacentHTML('beforeend', '<span class="cnt">' + (cnt > 999 ? '999+' : cnt) + '</span>');
      return b;
    }
    // フォルダの開閉（次に開いたときも保つ）
    const FOLD_KEY = 'feed_folded';
    const folded = new Set();
    try { for (const x of JSON.parse(localStorage.getItem(FOLD_KEY) || '[]')) folded.add(x); } catch (e) {}
    const saveFolded = () => { try { localStorage.setItem(FOLD_KEY, JSON.stringify([...folded])); } catch (e) {} };
    // サイドバー上部の「絞り込み（✕）＋⋯メニュー」は、全アプリ共通の部品（lib/ui.rb の MetisaUI.sideTools）
    const sideTools = MetisaUI.sideTools({
      input: $('filter'), menuTitle: 'メニュー（並び順・フォルダの開閉）',
      sort: { key: 'feed_sort', def: 'title', modes: [['title', 'タイトル順', '購読名の五十音・ABC順'], ['unread', '未読の多い順', '未読が多い購読を上に']] },
      onSort: () => renderTree(),
      items: [
        { label: 'フォルダをすべて開く', run: () => { folded.clear(); saveFolded(); renderTree(); } },
        { label: 'フォルダをすべて閉じる', run: () => { folders().forEach(n => folded.add(n)); saveFolded(); renderTree(); } },
        'sep', 'sort'
      ]
    });
    $('filter').addEventListener('input', () => renderTree());
    function renderTree() {
      const t = $('tree'); t.replaceChildren();
      const q = $('filter').value.trim().toLowerCase();
      const feedCmp = (a, b) => (sideTools.getSort() === 'unread' ? (b.unread - a.unread) || a.title.localeCompare(b.title, 'ja') : a.title.localeCompare(b.title, 'ja'));
      const match = f => !q || (f.title + ' ' + (f.url || '') + ' ' + (f.folder || '')).toLowerCase().includes(q);
      if (!q) {
        t.append(navBtn('all', '≡', 'すべて', totalUnread()));
        t.append(navBtn('unread', '●', '未読', 0));
        t.append(navBtn('star', '★', 'スター', 0));
        t.append(navBtn('media', '🎧', '音声・動画', 0));
      }
      const nerr = state.feeds.filter(f => f.error).length;
      if (nerr && !q) t.append(navBtn('errors', '⚠', 'エラーの購読', nerr, ' nv-err'));
      const addFeeds = (list, sub) => list.forEach(f => {
        const b = navBtn('feed:' + f.id, (f.title || '?').trim().charAt(0).toUpperCase(), f.title, f.unread, sub ? ' sub' : '');
        if (f.error) { b.title = 'エラー：' + f.error; b.insertAdjacentHTML('beforeend', '<span class="err" title="' + esc(f.error) + '">⚠</span>'); }
        t.append(b);
      });
      const none = state.feeds.filter(f => !f.folder && match(f)).sort(feedCmp);
      for (const name of folders()) {
        const list = state.feeds.filter(f => f.folder === name && match(f)).sort(feedCmp);
        if (q && !list.length) continue;
        const n = list.reduce((a, f) => a + f.unread, 0);
        const isFolded = !q && folded.has(name) && state.scope !== 'folder:' + name && !list.some(f => state.scope === 'feed:' + f.id);
        const h = document.createElement('div'); h.className = 'fold';
        const hb = document.createElement('button'); hb.type = 'button'; hb.dataset.scope = 'folder:' + name; hb.textContent = '📁 ' + name; hb.title = 'このフォルダの記事をまとめて表示';
        const tg = document.createElement('button'); tg.type = 'button'; tg.className = 'ftog'; tg.dataset.fold = name;
        tg.textContent = isFolded ? '▸' : '▾'; tg.title = isFolded ? 'フォルダを開く' : 'フォルダを閉じる';
        h.append(tg, hb);
        if (n) h.insertAdjacentHTML('beforeend', '<span class="cnt nv" style="width:auto;padding:0"><span class="cnt">' + n + '</span></span>');
        t.append(h);
        if (!isFolded) addFeeds(list, true);
      }
      if (none.length) {
        if (folders().length) { const h = document.createElement('div'); h.className = 'fold'; h.textContent = '未分類'; t.append(h); }
        addFeeds(none, folders().length > 0);
      }
      if (q && !t.children.length) t.insertAdjacentHTML('beforeend', '<div class="empty">該当する購読がありません。</div>');
      if (!state.feeds.length) t.insertAdjacentHTML('beforeend', '<div class="empty">まだ購読がありません。<br>下の「＋ 購読を追加」から、RSS／AtomのURL（またはサイトのURL）を登録してください。</div>');
    }
    $('tree').addEventListener('click', e => {
      const tg = e.target.closest('[data-fold]');
      if (tg) { const n = tg.dataset.fold; if (!folded.delete(n)) folded.add(n); saveFolded(); renderTree(); return; }
      const b = e.target.closest('[data-scope]');
      if (b) { selectScope(b.dataset.scope); if (window.innerWidth <= 720) document.body.classList.add('side-closed'); }
    });

    // ---------- 中：記事の一覧 ----------
    function scopeTitle() {
      const s = state.scope;
      if (s === 'all') return 'すべて'; if (s === 'unread') return '未読'; if (s === 'star') return 'スター'; if (s === 'media') return '🎧 音声・動画'; if (s === 'errors') return '⚠ エラーの購読';
      if (s.startsWith('feed:')) { const f = feedById(s.slice(5)); return f ? f.title : '購読'; }
      if (s.startsWith('folder:')) return '📁 ' + s.slice(7);
      return '';
    }
    // エラーになっている購読の管理画面（右側）。選んでまとめて解除、または再試行できる
    function renderErrorsView() {
      const bad = state.feeds.filter(f => f.error);
      const art = $('article');
      $('openLink').hidden = $('starBtn').hidden = $('readBtn').hidden = true;
      if (!bad.length) { art.innerHTML = '<div class="welcome">エラーの購読はありません。</div>'; return; }
      art.innerHTML = '<div class="inner"><h1>エラーの購読（' + bad.length + '件）</h1>' +
        '<div class="meta">取得に失敗している購読です。サイトの移転や終了、URLの変更が主な原因です。不要なものは解除できます。</div>' +
        '<div class="errtools"><label><input type="checkbox" id="errAll" checked> すべて選択</label>' +
        '<button type="button" id="errRetry">選択を再試行</button><button type="button" id="errDel" class="danger">選択を解除</button></div>' +
        '<ul class="errlist">' + bad.map(f => '<li><label><input type="checkbox" class="errck" value="' + esc(f.id) + '" checked>' +
          '<span class="en">' + esc(f.title) + '</span></label><div class="eu">' + esc(f.url) + '</div><div class="ee">⚠ ' + esc(f.error) + '</div></li>').join('') + '</ul></div>';
      const checked = () => [...art.querySelectorAll('.errck:checked')].map(c => c.value);
      $('errAll').onchange = e => art.querySelectorAll('.errck').forEach(c => { c.checked = e.target.checked; });
      $('errRetry').onclick = () => { const ids = checked(); if (!ids.length) return toast('購読を選んでください', true); refreshFeeds(state.feeds.filter(f => ids.includes(f.id)), true).then(() => { if (state.scope === 'errors') { renderTree(); renderErrorsView(); } }); };
      $('errDel').onclick = async () => {
        const ids = checked(); if (!ids.length) return toast('購読を選んでください', true);
        const names = state.feeds.filter(f => ids.includes(f.id)).map(f => '・' + f.title);
        if (!confirm('次の ' + ids.length + ' 件の購読を解除します。記事・既読の記録も削除されます。\n\n' + names.slice(0, 15).join('\n') + (names.length > 15 ? '\n…ほか ' + (names.length - 15) + ' 件' : '') + '\n\nよろしいですか？')) return;
        try {
          const j = await api('delete_many', { ids: ids.join(','), only_errors: '1' }, true); if (!j.ok) throw new Error(j.error);
          state.feeds = state.feeds.filter(f => !j.removed.includes(f.id));
          toast(j.removed.length + ' 件の購読を解除しました');
          if (state.feeds.some(f => f.error)) { renderTree(); renderErrorsView(); } else selectScope('all');
        } catch (e) { toast(e.message, true); }
      };
    }
    async function selectScope(scope, keepItem) {
      if (scope === 'errors' && !state.feeds.some(f => f.error)) scope = 'all';
      state.scope = scope; state.items = []; if (!keepItem) state.cur = null;
      $('ltitle').textContent = scopeTitle();
      try { history.replaceState(null, '', '#' + encodeURIComponent(scope)); } catch (e) {}
      renderTree();
      if (scope === 'errors') {
        state.total = 0; renderItems(); $('items').innerHTML = '<li class="empty">右の画面で、エラーの購読を選んで解除できます。</li>';
        document.body.classList.add('reading'); renderErrorsView(); return;
      }
      await loadItems(false);
      if (!keepItem) showArticle(null);
    }
    async function loadItems(append) {
      if (state.scope === 'errors' || state.loading) return; state.loading = true;
      try {
        const j = await api('items', { scope: state.scope, unread: state.onlyUnread ? '1' : '0', q: state.q, offset: append ? state.items.length : 0 });
        if (!j.ok) throw new Error(j.error || 'error');
        state.items = append ? state.items.concat(j.items) : j.items; state.total = j.total;
        renderItems();
      } catch (e) { if (e.message !== 'login') toast('記事を取得できませんでした：' + e.message, true); }
      finally { state.loading = false; }
    }
    function itemEl(it) {
      const li = document.createElement('li');
      const b = document.createElement('button'); b.type = 'button';
      b.className = 'it ' + (it.read ? 'read' : 'unread') + (state.cur && state.cur.id === it.id && state.cur.feed === it.feed ? ' active' : '');
      b.dataset.k = it.feed + ':' + it.id;
      b.innerHTML = '<span class="t">' + (it.star ? '<span class="st">★</span> ' : '') + (it.media ? '<span class="mk">' + (it.media === 'video' ? '🎬' : '🎧') + '</span> ' : '') + esc(it.title) + '</span>' +
        '<span class="m"><span class="fn">' + esc(it.feed_title) + (it.author ? ' ・ ' + esc(it.author) : '') + '</span><span>' + (it.duration ? esc(fmtDur(it.duration)) + ' ・ ' : '') + esc(fmtDate(it.date)) + '</span></span>' +
        (it.summary ? '<span class="s">' + esc(it.summary) + '</span>' : '');
      li.append(b); return li;
    }
    function renderItems() {
      if (typeof syncNav === 'function') syncNav();
      const ul = $('items'); ul.replaceChildren();
      state.items.forEach(it => ul.append(itemEl(it)));
      if (!state.items.length) ul.innerHTML = '<li class="empty">' + (state.feeds.length ? (state.onlyUnread || state.scope === 'unread' ? '未読の記事はありません。' : state.scope === 'star' ? 'スターを付けた記事はありません。' : '記事がありません。「更新」を押してください。') : '購読を追加すると、記事がここに並びます。') + '</li>';
      if (state.items.length < state.total) {
        const li = document.createElement('li'); const m = document.createElement('button'); m.id = 'more'; m.type = 'button'; m.textContent = 'もっと見る（残り ' + (state.total - state.items.length) + ' 件）';
        m.onclick = () => loadItems(true); li.append(m); ul.append(li);
      }
      $('unreadBtn').classList.toggle('on', state.onlyUnread);
      $('moreBtn').hidden = !(state.scope.startsWith('feed:') || state.scope.startsWith('folder:'));   // メニューの項目があるのは購読・フォルダのとき
    }
    $('items').addEventListener('click', e => {
      const b = e.target.closest('.it'); if (!b) return;
      const [feed, id] = b.dataset.k.split(':');
      openItem(state.items.find(x => x.feed === feed && x.id === id));
    });

    // ---------- 右：記事 ----------
    // 前／次の記事ボタン（今の一覧の並び順で前後。端では隠す）
    function curIndex() { return state.cur ? state.items.findIndex(x => x.id === state.cur.id && x.feed === state.cur.feed) : -1; }
    function syncNav() {
      const i = curIndex(), on = !!state.cur && i >= 0;
      $('prevNav').hidden = !on; $('nextNav').hidden = !on;
      $('prevNav').disabled = !on || i <= 0;
      $('nextNav').disabled = !on || i >= state.items.length - 1;
    }
    function stepItem(d) { const i = curIndex(); if (i >= 0) openItem(state.items[i + d]); }
    function showArticle(it, content, full) {
      const art = $('article');
      syncNav();
      $('openLink').hidden = $('starBtn').hidden = $('readBtn').hidden = !it;
      if (!it) { art.innerHTML = '<div class="welcome">記事を選ぶと、ここに表示されます。<br><small>j / k：次・前の記事　s：スター　m：既読／未読　r：更新　o：元の記事</small></div>'; document.body.classList.remove('reading'); return; }
      if (it.link) $('openLink').href = it.link; else $('openLink').hidden = true;
      syncReaderButtons(it);
      art.innerHTML = '<div class="inner"><h1>' + (it.link ? '<a href="' + esc(it.link) + '" target="_blank" rel="noopener noreferrer">' + esc(it.title) + '</a>' : esc(it.title)) + '</h1>' +
        '<div class="meta">' + esc(it.feed_title || (feedById(it.feed) || {}).title || '') + (it.author ? ' ・ ' + esc(it.author) : '') + ' ・ ' + esc(fmtDate(it.date, true)) + '</div>' +
        '<div class="body">' + (content == null ? '<p style="color:#888">読み込み中…</p>' : (content || '<p style="color:#888">本文がありません。「元の記事を開く」から読めます。</p>')) + '</div></div>';
      art.scrollTop = 0;
      if (full && full.media) {
        const m = full.media, box = document.createElement('div'); box.className = 'pl';
        if (m.kind === 'video') {
          const v = document.createElement('video'); v.controls = true; v.preload = 'metadata'; v.setAttribute('playsinline', ''); v.src = m.url; v.setAttribute('referrerpolicy', 'no-referrer');
          v.addEventListener('error', () => toast('動画を再生できませんでした。「元の記事を開く」から確認してください', true));
          v.addEventListener('play', () => { const a = $('plAudio'); if (!a.paused) a.pause(); if (!queueHas(it)) snapQueue(); });
          v.addEventListener('ended', () => { if (!it.read) setRead([it], true, true); advance(it); });
          box.append(v);
          const tg = document.createElement('button'); tg.type = 'button'; tg.className = 'autoTgl'; tg.title = '音声・動画を続けて再生する'; box.append(tg); tg.onclick = toggleAuto; syncAuto();
          if (wantPlay) { wantPlay = false; v.play().catch(() => toast('自動再生がブロックされました。再生ボタンを押してください', true)); }
        } else {
          if (full.cover) box.insertAdjacentHTML('beforeend', '<img class="cv" alt="" referrerpolicy="no-referrer" src="' + esc(full.cover) + '">');
          const pb = document.createElement('button'); pb.type = 'button'; pb.className = 'play'; pb.id = 'playBtn';
          const saved = getPos(it);
          pb.textContent = isCurrentPlaying(it) ? '⏸ 一時停止' : (saved > 5 ? '▶ 続きから再生（' + fmtDur(saved) + '）' : '▶ 再生');
          pb.onclick = () => { if (!queueHas(it)) snapQueue(); playItem(it, full); };
          box.append(pb);
          box.insertAdjacentHTML('beforeend', '<span class="info">' + (full.duration ? '長さ ' + esc(fmtDur(full.duration)) + ' ・ ' : '') + '再生中も、ほかの記事を見られます</span>');
        }
        const inner = art.querySelector('.inner'); inner.insertBefore(box, inner.querySelector('.body'));
      }
    }

    // ---------- 音声の再生（画面下のバー。記事を切り替えても止まらない） ----------
    const aud = $('plAudio');
    // ---------- 連続再生（音声・動画だけ。一覧の並び順で次の音声・動画へ進む） ----------
    let autoPlay = true, queue = null, wantPlay = false;
    try { if (localStorage.getItem('feed_autoplay') === '0') autoPlay = false; } catch (e) {}
    const sameItem = (a, b) => a && b && a.feed === b.feed && a.id === b.id;
    function snapQueue() { queue = state.items.filter(x => x.media); }
    function queueHas(it) { return !!queue && queue.some(x => sameItem(x, it)); }
    function syncAuto() { document.querySelectorAll('.autoTgl').forEach(b => { b.classList.toggle('on', autoPlay); b.textContent = autoPlay ? '連続再生 ON' : '連続再生 OFF'; }); }
    function toggleAuto() { autoPlay = !autoPlay; try { localStorage.setItem('feed_autoplay', autoPlay ? '1' : '0'); } catch (e) {} syncAuto(); }
    $('plAuto').onclick = toggleAuto; syncAuto();
    let advancing = false;
    async function advance(cur) {
      if (!autoPlay || !queue || advancing) return;
      advancing = true;
      try {
        let i = queue.findIndex(x => sameItem(x, cur));
        if (i < 0) return;
        if (i === queue.length - 1 && state.items.length < state.total && typeof loadItems === 'function') {
          try { await loadItems(true); queue = queue.concat(state.items.filter(x => x.media && !queue.some(q => sameItem(q, x)))); } catch (e) {}
        }
        const nx = queue[i + 1];
        if (!nx) { toast('最後まで再生しました'); return; }
        const it = state.items.find(x => sameItem(x, nx)) || nx;
        const j = await api('item', { feed: it.feed, id: it.id });
        if (!j.ok) throw new Error(j.error);
        if (j.item.media && j.item.media.kind === 'video') { await openItem(it, true); }
        else if (j.item.media) { playItem(it, j.item); }
        else { advancing = false; return advance(it); }
      } catch (e) { toast('次の再生に進めませんでした：' + e.message, true); }
      finally { advancing = false; }
    }
    let playing = null;   // { feed, id, title, feedTitle }
    const posKey = it => 'feedpos:' + it.feed + ':' + it.id;
    function getPos(it) { try { return +localStorage.getItem(posKey(it)) || 0; } catch (e) { return 0; } }
    function setPos(it, v) { try { if (v > 0) localStorage.setItem(posKey(it), String(Math.floor(v))); else localStorage.removeItem(posKey(it)); } catch (e) {} }
    const isCurrentPlaying = it => playing && state.cur && playing.feed === it.feed && playing.id === it.id && !aud.paused;
    try { const r = localStorage.getItem('feedrate'); if (r) { $('plRate').value = r; aud.defaultPlaybackRate = +r; } } catch (e) {}
    function playItem(it, full) {
      const m = full.media;
      if (playing && playing.id === it.id && playing.feed === it.feed) { if (aud.paused) aud.play(); else aud.pause(); return; }
      if (playing) setPos(playing, aud.currentTime);
      playing = { feed: it.feed, id: it.id, title: it.title, feedTitle: it.feed_title || (feedById(it.feed) || {}).title || '', cover: full.cover, tried: false };
      aud.src = m.url; aud.playbackRate = +$('plRate').value || 1;
      const start = getPos(it);
      aud.onloadedmetadata = () => { if (start > 5 && start < aud.duration - 10) aud.currentTime = start; aud.onloadedmetadata = null; };
      aud.play().catch(() => {});
      $('plTitle').innerHTML = '<span></span><small></small>'; $('plTitle').firstChild.textContent = it.title; $('plTitle').lastChild.textContent = playing.feedTitle;
      document.body.classList.add('playing');
      if ('mediaSession' in navigator) {
        try {
          navigator.mediaSession.metadata = new MediaMetadata({ title: it.title, artist: playing.feedTitle, artwork: full.cover ? [{ src: full.cover }] : [] });
          navigator.mediaSession.setActionHandler('seekbackward', () => { aud.currentTime = Math.max(0, aud.currentTime - 15); });
          navigator.mediaSession.setActionHandler('seekforward', () => { aud.currentTime += 30; });
        } catch (e) {}
      }
      refreshPlayBtn();
    }
    function refreshPlayBtn() {
      const pb = $('playBtn'); if (!pb || !state.cur) return;
      if (playing && playing.feed === state.cur.feed && playing.id === state.cur.id) pb.textContent = aud.paused ? '▶ 再生' : '⏸ 一時停止';
    }
    let lastSave = 0;
    aud.addEventListener('timeupdate', () => { if (playing && Date.now() - lastSave > 4000) { lastSave = Date.now(); setPos(playing, aud.currentTime); } });
    aud.addEventListener('pause', () => { if (playing) setPos(playing, aud.currentTime); refreshPlayBtn(); });
    aud.addEventListener('play', refreshPlayBtn);
    aud.addEventListener('ended', () => {
      if (!playing) return; setPos(playing, 0);
      const it = state.items.find(x => x.feed === playing.feed && x.id === playing.id); if (it && !it.read) setRead([it], true, true);
      const done = { feed: playing.feed, id: playing.id };
      refreshPlayBtn(); advance(done);
    });
    aud.addEventListener('error', () => {
      if (!playing) return;
      // http:// の音声がブラウザに止められたときは、https:// で1度だけ試す
      if (!playing.tried && /^http:\/\//i.test(aud.src)) { playing.tried = true; aud.src = aud.src.replace(/^http:/i, 'https:'); aud.play().catch(() => {}); return; }
      toast('再生できませんでした。「元の記事を開く」から確認してください', true);
    });
    $('plBack').onclick = () => { aud.currentTime = Math.max(0, aud.currentTime - 15); };
    $('plFwd').onclick = () => { aud.currentTime = Math.min(aud.duration || 1e9, aud.currentTime + 30); };
    $('plRate').onchange = () => { aud.playbackRate = +$('plRate').value; aud.defaultPlaybackRate = +$('plRate').value; try { localStorage.setItem('feedrate', $('plRate').value); } catch (e) {} };
    $('plClose').onclick = () => { if (playing) setPos(playing, aud.currentTime); aud.pause(); aud.removeAttribute('src'); aud.load(); playing = null; document.body.classList.remove('playing'); refreshPlayBtn(); };
    $('plTitle').onclick = () => {
      if (!playing) return;
      const it = state.items.find(x => x.feed === playing.feed && x.id === playing.id);
      if (it) openItem(it); else selectScope('feed:' + playing.feed);
    };
    function syncReaderButtons(it) {
      $('starBtn').textContent = it.star ? '★ スター済み' : '☆ スター';
      $('starBtn').classList.toggle('on', !!it.star);
      $('readBtn').textContent = it.read ? '未読にする' : '既読にする';
    }
    async function openItem(it, autoplay) {
      if (!it) return;
      wantPlay = !!autoplay;
      state.cur = it;
      document.body.classList.add('reading');
      renderItems(); showArticle(it, null);
      scrollActiveIntoView();
      try {
        const j = await api('item', { feed: it.feed, id: it.id });
        if (state.cur !== it) return;
        if (!j.ok) throw new Error(j.error);
        showArticle(it, j.item.content, j.item);
      } catch (e) { if (state.cur === it) showArticle(it, '<p style="color:#b3261e">本文を取得できませんでした：' + esc(e.message) + '</p>'); }
      if (!it.read) setRead([it], true, true);
    }
    function scrollActiveIntoView() { const a = document.querySelector('#items .it.active'); if (a) a.scrollIntoView({ block: 'nearest' }); }
    async function mark(items, params) {
      const refs = items.map(i => i.feed + ':' + i.id).join(',');
      const j = await api('mark', Object.assign({ items: refs }, params), true);
      if (!j.ok) throw new Error(j.error);
    }
    async function setRead(items, read, silent) {
      const targets = items.filter(i => i.read !== read); if (!targets.length) return;
      targets.forEach(i => { i.read = read; const f = feedById(i.feed); if (f) f.unread = Math.max(0, f.unread + (read ? -1 : 1)); });
      renderTree(); renderItems(); if (state.cur) syncReaderButtons(state.cur);
      try { await mark(targets, { read: read ? '1' : '0' }); }
      catch (e) { targets.forEach(i => { i.read = !read; const f = feedById(i.feed); if (f) f.unread = Math.max(0, f.unread + (read ? 1 : -1)); }); renderTree(); renderItems(); toast('保存できませんでした：' + e.message, true); }
    }
    async function toggleStar(it) {
      if (!it) return;
      it.star = !it.star; state.stars += it.star ? 1 : -1; renderItems(); syncReaderButtons(it);
      try { await mark([it], { star: it.star ? '1' : '0' }); }
      catch (e) { it.star = !it.star; renderItems(); syncReaderButtons(it); toast('保存できませんでした：' + e.message, true); }
    }
    $('starBtn').onclick = () => toggleStar(state.cur);
    $('readBtn').onclick = () => { if (state.cur) setRead([state.cur], !state.cur.read); };
    $('backBtn').onclick = () => document.body.classList.remove('reading');

    // ---------- 更新 ----------
    let refreshing = false;
    async function refreshFeeds(list, force) {
      if (refreshing) return toast('更新中です');
      if (!list.length) return toast('購読がありません');
      refreshing = true; $('refreshBtn').disabled = true;
      let done = 0, added = 0, errs = 0; const total = list.length;
      const label = () => { $('refreshBtn').textContent = '更新中 ' + done + '/' + total; };
      label();
      const queue = list.slice();
      const worker = async () => {
        while (queue.length) {
          const f = queue.shift();
          try {
            const j = await api('refresh', { id: f.id, force: force ? '1' : '0' }, true);
            if (j.feed) Object.assign(feedById(f.id) || {}, j.feed);
            added += j.new || 0; if (!j.ok) errs++;
          } catch (e) { errs++; }
          done++; label(); renderTree();
        }
      };
      await Promise.all([worker(), worker(), worker()]);
      refreshing = false; $('refreshBtn').disabled = false; $('refreshBtn').textContent = '更新';
      await loadItems(false);
      toast(added ? '新しい記事が ' + added + ' 件ありました' + (errs ? '（取得できない購読 ' + errs + ' 件）' : '') : (errs ? '取得できない購読が ' + errs + ' 件あります（左の ⚠ を確認）' : '新しい記事はありません'), !added && errs > 0);
    }
    function scopeFeeds() {
      const s = state.scope;
      if (s.startsWith('feed:')) return state.feeds.filter(f => 'feed:' + f.id === s);
      if (s.startsWith('folder:')) return state.feeds.filter(f => 'folder:' + f.folder === s);
      return state.feeds;
    }
    $('refreshBtn').onclick = () => refreshFeeds(scopeFeeds(), true);
    $('unreadBtn').onclick = () => { state.onlyUnread = !state.onlyUnread; try { localStorage.setItem('feed_unread_only', state.onlyUnread ? '1' : '0'); } catch (_) {} loadItems(false); };
    let qTimer; $('q').addEventListener('input', () => { clearTimeout(qTimer); qTimer = setTimeout(() => { state.q = $('q').value.trim(); loadItems(false); }, 300); });

    // ---------- ダイアログ ----------
    function dialog(html, onMount) {
      const d = $('dlg'); d.innerHTML = '<div class="box">' + html + '</div>'; d.hidden = false;
      const close = () => { d.hidden = true; d.innerHTML = ''; };
      d.onclick = e => { if (e.target === d) close(); };
      d.querySelectorAll('[data-close]').forEach(b => b.onclick = close);
      onMount && onMount(d, close);
      const first = d.querySelector('input,textarea'); if (first) first.focus();
      return close;
    }
    const folderOptions = () => '<datalist id="folderList">' + folders().map(f => '<option value="' + esc(f) + '">').join('') + '</datalist>';
    function addDialog() {
      dialog('<h2>購読を追加</h2><label for="dUrl">RSS／AtomのURL（サイトのURLでも探します）</label><input type="text" id="dUrl" placeholder="https://example.com/feed.xml" autocomplete="off">' +
        '<label for="dFolder">フォルダ（任意）</label><input type="text" id="dFolder" list="folderList" maxlength="40" placeholder="例：ニュース">' + folderOptions() +
        '<div class="acts"><span class="msg" id="dMsg"></span><button data-close>キャンセル</button><button class="primary" id="dOk">追加</button></div>', (d, close) => {
        const go = async () => {
          const url = $('dUrl').value.trim(); if (!url) return;
          $('dOk').disabled = true; $('dMsg').style.color = '#667'; $('dMsg').textContent = '確認中…';
          try {
            const j = await api('add', { url, folder: $('dFolder').value.trim() }, true);
            if (!j.ok) throw new Error(j.error);
            state.feeds.push(j.feed); close(); renderTree();
            toast('「' + j.feed.title + '」を追加しました（' + j.count + '件）');
            selectScope('feed:' + j.feed.id);
          } catch (e) { $('dMsg').style.color = '#b3261e'; $('dMsg').textContent = e.message; $('dOk').disabled = false; }
        };
        $('dOk').onclick = go;
        d.querySelectorAll('input').forEach(i => i.addEventListener('keydown', e => { if (e.key === 'Enter') { e.preventDefault(); go(); } }));
      });
    }
    function editDialog(f) {
      dialog('<h2>購読の設定</h2><label for="eTitle">名前</label><input type="text" id="eTitle" maxlength="120" value="' + esc(f.title) + '">' +
        '<label for="eFolder">フォルダ</label><input type="text" id="eFolder" list="folderList" maxlength="40" value="' + esc(f.folder) + '" placeholder="（なし）">' + folderOptions() +
        '<div class="hint">URL：' + esc(f.url) + (f.error ? '<br><span style="color:#b3261e">直近のエラー：' + esc(f.error) + '</span>' : '') + '</div>' +
        '<div class="acts"><span class="msg" id="dMsg"></span><button data-close>キャンセル</button><button class="primary" id="dOk">保存</button></div>', (d, close) => {
        $('dOk').onclick = async () => {
          try {
            const j = await api('update', { id: f.id, title: $('eTitle').value, folder: $('eFolder').value }, true);
            if (!j.ok) throw new Error(j.error);
            f.title = $('eTitle').value.trim() || f.title; f.folder = $('eFolder').value.trim(); close(); renderTree(); $('ltitle').textContent = scopeTitle(); loadItems(false);
          } catch (e) { $('dMsg').textContent = e.message; }
        };
      });
    }
    async function deleteFeed(f) {
      if (!confirm('「' + f.title + '」の購読を解除します。記事・既読の記録も削除されます。よろしいですか？')) return;
      try {
        const j = await api('delete', { id: f.id }, true); if (!j.ok) throw new Error(j.error);
        state.feeds = state.feeds.filter(x => x.id !== f.id); toast('購読を解除しました'); selectScope('all');
      } catch (e) { toast(e.message, true); }
    }
    function opmlDialog() {
      dialog('<h2>OPML（購読リストの読み込み・書き出し）</h2><div class="hint">他のRSSリーダーから購読をまとめて移せます。</div>' +
        '<label for="oFile">OPMLファイルを読み込む</label><input type="file" id="oFile" accept=".opml,.xml,text/xml,application/xml">' +
        '<div class="acts"><span class="msg" id="dMsg"></span><a class="btn" href="' + ep + '?action=opml_export" style="padding:6px 12px;border:1px solid #bbb;border-radius:4px;color:#222;text-decoration:none;background:#fafafa">書き出し（ダウンロード）</a><button data-close>閉じる</button></div>', () => {
        $('oFile').onchange = async e => {
          const file = e.target.files[0]; if (!file) return;
          $('dMsg').style.color = '#667'; $('dMsg').textContent = '読み込み中…';
          try {
            const text = await file.text();
            const j = await api('opml_import', { opml: text }, true); if (!j.ok) throw new Error(j.error);
            $('dMsg').textContent = j.added + '件を追加しました' + (j.skipped ? '（登録済み・無効 ' + j.skipped + '件は除く）' : '');
            await loadAll(); if (j.added) refreshFeeds(state.feeds.filter(f => !f.last_fetch), true);
          } catch (err) { $('dMsg').style.color = '#b3261e'; $('dMsg').textContent = err.message; }
        };
      });
    }
    $('addBtn').onclick = addDialog; $('opmlBtn').onclick = opmlDialog;
    $('moreBtn').onclick = e => {
      const s = state.scope, items = [];
      if (s.startsWith('feed:')) { const f = feedById(s.slice(5)); if (f) {
        items.push({ label: '名前・フォルダを変更', run: () => editDialog(f) });
        if (f.site) items.push({ label: 'サイトを開く', run: () => window.open(f.site, '_blank', 'noopener') });
        items.push({ label: '購読を解除', run: () => deleteFeed(f) });
      } }
      if (s.startsWith('folder:')) items.push({ label: 'フォルダ名を変更', run: async () => {
        const old = s.slice(7), nn = prompt('新しいフォルダ名', old); if (nn === null) return;
        const j = await api('rename_folder', { from: old, to: nn }, true); if (j.ok) { await loadAll(); selectScope(nn.trim() ? 'folder:' + nn.trim() : 'all'); } } });
      if (items.length) window.MetisaUI.menu(e.currentTarget, items);
    };
    // このビューをすべて既読にする（確認なし）
    $('readAllBtn').onclick = async () => {
      const s = state.scope, b = $('readAllBtn');
      b.disabled = true;
      try { const j = await api('markall', { scope: s === 'unread' || s === 'star' ? 'all' : s }, true); if (!j.ok) throw new Error(j.error); toast(j.marked + '件を既読にしました'); await loadAll(true); }
      catch (er) { toast(er.message, true); }
      b.disabled = false;
    };

    // ---------- キーボード ----------
    $('prevNav').onclick = () => stepItem(-1);
    $('nextNav').onclick = () => stepItem(1);
    document.addEventListener('keydown', e => {
      if (e.target.closest('input,textarea,select') || e.ctrlKey || e.metaKey || e.altKey || !$('dlg').hidden) return;
      const k = e.key, idx = state.cur ? state.items.findIndex(x => x.id === state.cur.id && x.feed === state.cur.feed) : -1;
      if (k === 'j') openItem(state.items[idx + 1]);
      else if (k === 'k') openItem(state.items[Math.max(0, idx - 1)]);
      else if (k === 's') toggleStar(state.cur);
      else if (k === 'm' && state.cur) setRead([state.cur], !state.cur.read);
      else if (k === 'p' && playing) { if (aud.paused) aud.play(); else aud.pause(); }
      else if (k === 'r') $('refreshBtn').click();
      else if (k === 'u') $('unreadBtn').click();
      else if (k === 'o' && state.cur && state.cur.link) window.open(state.cur.link, '_blank', 'noopener');
      else return;
      e.preventDefault();
    });

    // ---------- 起動 ----------
    async function loadAll(reload) {
      const j = await api('list'); if (!j.ok) throw new Error(j.error);
      state.feeds = j.feeds; state.stars = j.stars; renderTree();
      if (reload) await loadItems(false);
    }
    const newBtn = $('newFeed'); if (newBtn) newBtn.onclick = addDialog;
    const menuBtn = $('menu'); if (menuBtn) menuBtn.onclick = () => document.body.classList.toggle('side-closed');
    (async () => {
      if (window.innerWidth <= 720) document.body.classList.add('side-closed');
      try {
        await loadAll();
        let scope = 'all';
        try { scope = decodeURIComponent(location.hash.slice(1)) || 'all'; } catch (e) {}
        if (!/^(all|unread|star|media|errors|feed:[a-f0-9]{12}|folder:.+)$/.test(scope) || (scope.startsWith('feed:') && !feedById(scope.slice(5)))) scope = 'all';
        await selectScope(scope);
        // 開いたとき、しばらく更新していない購読を自動で更新する（30分以上）
        const stale = state.feeds.filter(f => Date.now() / 1000 - f.last_fetch > 1800);
        if (stale.length) refreshFeeds(stale, false);
      } catch (e) { if (e.message !== 'login') toast('読み込めませんでした：' + e.message, true); }
    })();
  })();
  </script>
  </body>
  </html>
  HTML
end
