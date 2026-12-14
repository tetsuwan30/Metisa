# frozen_string_literal: true
require 'cgi'
require 'uri'

module Metisa
  # 横断検索（共通サービス）。Wiki / Ticket / DB / Board を、各アプリの保存ファイルから直接探す。
  # 索引は持たない（ファイル保存・小〜中規模の運用向け）。件数が増えて遅くなったら索引ファイルを検討する。
  module Search
    APPS = %w[wiki ticket db board].freeze
    MAX_TERMS = 5
    MAX_QUERY = 100
    SNIPPET   = 60
    DEFAULT_LIMIT = 50

    module_function

    def terms(query)
      query.to_s.dup.force_encoding('UTF-8').scrub.downcase.split(/[[:space:]]+/).reject(&:empty?).first(MAX_TERMS)
    end

    def strip_html(html)
      CGI.unescapeHTML(html.to_s.gsub(/<[^>]*>/, ' ')).gsub(/[[:space:]]+/, ' ').strip
    end

    # 全語を含むものだけを採用（AND検索）。題名の一致は本文より高く評価する。
    def score(title, body, words)
      t = title.to_s.downcase
      b = body.to_s.downcase
      total = 0
      words.each do |w|
        in_t = t.include?(w)
        n = b.scan(w).size
        return nil unless in_t || n.positive?
        total += (in_t ? 10 : 0) + [n, 5].min
      end
      total
    end

    def snippet(body, words)
      text = body.to_s
      return '' if text.empty?
      low = text.downcase
      pos = words.map { |w| low.index(w) }.compact.min
      return text[0, SNIPPET * 2].to_s if pos.nil?
      from = [pos - SNIPPET / 2, 0].max
      (from.positive? ? '…' : '') + text[from, SNIPPET * 2].to_s + (from + SNIPPET * 2 < text.length ? '…' : '')
    end

    def hit(app, kind, title, body, url, words, extra_title = '')
      s = score(title.to_s + ' ' + extra_title.to_s, body, words)
      return nil unless s
      { app: app, kind: kind, title: title.to_s, url: url, snippet: snippet(body, words), score: s }
    end

    # ---------- アプリごとの検索 ----------

    def wiki(words)
      Dir.glob(File.join(WikiApp::DATA_DIR, '*.html')).map do |f|
        id = File.basename(f, '.html')
        next nil unless WikiApp.valid_name?(id) && !WikiApp.reserved_id?(id)   # ホームは専用画面（旧 home.html は対象外）
        raw = File.read(f, encoding: 'utf-8')
        raw = raw.gsub(/<div class="papyru-map"[^>]*?data-mk="([^"]*)"[^>]*>/) { " 地図: #{Regexp.last_match(1)} " }   # 地図のピンの名前も検索対象にする
        body = strip_html(raw)
        tags = WikiApp.read_tags(id).map { |t| "##{t}" }.join(' ')   # タグも検索対象（表示はしない）
        hit('wiki', 'ページ', WikiApp.read_title(id), body, "/wiki/#{id}", words, tags)
      end.compact
    end

    def ticket(words)
      TicketApp.all_issues.map do |i|
        body = [i['description'], Array(i['labels']).join(' '), Array(i['comments']).map { |c| c['body'] }.join(' ')].join(' ')
        body = body.gsub(/[[:space:]]+/, ' ').strip
        # 担当者・報告者は、表示には出さず一致の判定にだけ使う（メールと表示名）
        people = [i['assignee'], i['reporter']].map(&:to_s).reject(&:empty?).flat_map { |e| [e, Metisa::Users.display_name(e)] }.join(' ')
        hit('ticket', i['id'].to_s, "#{i['id']} #{i['title']}", body, "/ticket/#{i['id']}", words, people)
      end.compact
    end

    def db(words)
      out = []
      DbApp.list_schemas.each do |s|
        smeta = DbApp.read_json(DbApp.schema_meta_path(s), {})
        DbApp.list_objects(s).each do |o|
          meta = DbApp.read_json(DbApp.objects_meta_path(s, o), {})
          fields = Array(meta['fields'])
          label = [smeta['title'].to_s.empty? ? s : smeta['title'], meta['title'].to_s.empty? ? o : meta['title']].join(' / ')
          # テーブル（表）そのもの
          h = hit('db', 'テーブル', label, meta['description'].to_s, "/db/?#{URI.encode_www_form('s' => s, 'o' => o)}", words)
          out << h if h
          DbApp.item_ids(s, o).each do |id|
            it = DbApp.read_item(s, o, id)
            next unless it && it['elements'].is_a?(Hash)
            first = fields.find { |f| %w[text longtext].include?(f['type']) && !it['elements'][f['key']].to_s.empty? }
            title = first ? it['elements'][first['key']].to_s[0, 80] : id
            body = fields.map { |f| "#{f['label']}: #{it['elements'][f['key']]}" unless it['elements'][f['key']].nil? }.compact.join(' / ')
            h = hit('db', label, title, body, "/db/?#{URI.encode_www_form('s' => s, 'o' => o, 'id' => id)}", words, label)
            out << h if h
          end
        end
      end
      out
    end

    def board(words)
      Dir.glob(File.join(BoardApp::DATA_DIR, '*.json')).map do |f|
        id = File.basename(f, '.json')
        next nil unless BoardApp.valid_name?(id)
        data = BoardApp.read_board(id)
        next nil unless data.is_a?(Hash)
        texts = Array(data['shapes']).map { |s| s['text'].to_s }.reject(&:empty?)
        texts += Array(data['links']).map { |l| l['label'].to_s }.reject(&:empty?)
        hit('board', 'ボード', BoardApp.read_title(id), texts.join(' / ').gsub(/[[:space:]]+/, ' '), "/board/#{id}", words)
      end.compact
    end

    # query: 検索語 / apps: 絞り込み（空なら全部） / limit: 返す件数
    def run(query, apps: [], limit: DEFAULT_LIMIT)
      q = query.to_s.strip[0, MAX_QUERY].to_s
      words = terms(q)
      return { query: q, total: 0, counts: {}, results: [] } if words.empty?
      targets = apps.empty? ? APPS : (APPS & apps.map(&:to_s))
      results = []
      errors = []
      targets.each do |app|
        begin
          results.concat(send(app, words))
        rescue StandardError => e
          warn "[metisa search] #{app}: #{e.class}: #{e.message}"
          errors << app
        end
      end
      counts = Hash.new(0)
      results.each { |r| counts[r[:app]] += 1 }
      results.sort_by! { |r| [-r[:score], r[:title]] }
      out = { query: q, total: results.size, counts: counts, results: results.first(limit.to_i.clamp(1, 200)) }
      out[:errors] = errors unless errors.empty?
      out
    end
  end
end
