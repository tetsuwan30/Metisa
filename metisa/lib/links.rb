# frozen_string_literal: true
require 'cgi'
require 'json'

module Metisa
  # 被リンク（共通サービス）。「このページ／チケットを、どこが参照しているか」を調べる。
  # 索引は持たず、Wiki の本文とチケットの説明・コメントを、その場でたどる（Search と同じ方針）。
  #   Wiki 本文  ：<a href="…"> が指す Wiki ページ／チケット（data-ticket 付きのリンクも含む）
  #   チケット   ：説明・コメントの中の KEY-12（実在するもの）と、Wiki ページのURL
  #   Board      ：図形に付けたリンク（Wiki ページ／チケット）
  module Links
    TICKET_ID = /\b([A-Z][A-Z0-9]{1,9}-[0-9]+)\b/
    URL_TOKEN = %r{https?://[^\s<>"']+|(?<![\w.:/])/[A-Za-z0-9_\-./?=&%]+}
    SNIPPET   = 50

    module_function

    # target = [:wiki, id] / [:ticket, id]。参照元の一覧（更新が新しい順）を返す
    def backlinks(app, id)
      want = [app.to_sym, id.to_s]
      found = {}   # [app, id] => { where: ... }
      add = lambda do |src, where|
        found[src] ||= where unless src == want
      end
      scan_wiki(want, add)
      scan_tickets(want, add)
      scan_boards(want, add)
      found.map { |(a, i), where| describe(a, i, where) }.compact.sort_by { |h| -h[:t] }.map { |h| h.reject { |k, _| k == :t } }
    end

    # ---- 参照の読み取り ----

    def scan_wiki(want, add)
      Dir.glob(File.join(WikiApp::DATA_DIR, '*.html')).each do |f|
        sid = File.basename(f, '.html')
        next unless WikiApp.valid_name?(sid) && !WikiApp.reserved_id?(sid)
        html = File.read(f, encoding: 'utf-8')
        html.scan(%r{<a\b([^>]*)>(.*?)</a>}m) do |attrs, inner|
          href = CGI.unescapeHTML(attrs[/\bhref\s*=\s*"([^"]*)"/i, 1].to_s)
          tk = attrs[/\bdata-ticket\s*=\s*"([^"]*)"/i, 1]
          dd = attrs[/\bdata-doc\s*=\s*"([^"]*)"/i, 1]
          tgt = tk ? [:ticket, tk] : (dd ? resolve("#doc=#{dd}") : resolve(href, :wiki))
          next unless tgt == want
          add.call([:wiki, sid], Search.strip_html(inner)[0, SNIPPET])
        end
      end
    end

    def scan_tickets(want, add)
      TicketApp.all_issues.each do |i|
        parts = [['説明', i['description']]] + Array(i['comments']).map { |c| ['コメント', c['body']] }
        parts.each do |label, text|
          text = text.to_s
          hit = text.scan(TICKET_ID).flatten.include?(want[1]) && want[0] == :ticket
          hit ||= text.scan(URL_TOKEN).any? { |u| resolve(u) == want }
          add.call([:ticket, i['id']], label) if hit
        end
      end
    end

    # Board の図形に付けたリンク（shape['ref'] = { app, id, title }）
    def scan_boards(want, add)
      Dir.glob(File.join(BoardApp::DATA_DIR, '*.json')).each do |f|
        bid = File.basename(f, '.json')
        next unless BoardApp.valid_name?(bid)
        board = JSON.parse(File.read(f, encoding: 'utf-8')) rescue next
        Array(board['shapes']).each do |sh|
          r = sh['ref']
          next unless r.is_a?(Hash) && [r['app'].to_s.to_sym, r['id'].to_s] == want
          add.call([:board, bid], sh['text'].to_s.gsub(/[[:space:]]+/, ' ').strip[0, SNIPPET])
        end
      end
    end

    # URL → [:wiki, id] / [:ticket, key]（どちらでもなければ nil）。
    # 設置場所（/Metisa/wiki/ など）に依らないよう、末尾の「…/wiki/」「…/ticket/」の形で判定する。
    # 相対リンク（?id=… だけ）は default_app のものとみなす
    def resolve(url, default_app = nil)
      # 本文に保存される Wiki 内リンクの形：#doc=<ID>
      if (m = url.to_s.strip.match(/\A#doc=([A-Za-z0-9_-]+)\z/))
        return WikiApp.valid_name?(m[1]) && !WikiApp.reserved_id?(m[1]) ? [:wiki, m[1]] : nil
      end
      u = url.to_s.strip.sub(/#.*\z/m, '')
      path, query = u.split('?', 2)
      path = path.to_s.sub(%r{\Ahttps?://[^/]+}i, '')
      qid = query.to_s[/(?:\A|&)id=([^&]+)/, 1]
      qid = CGI.unescape(qid) if qid
      app, id = locate(path, qid, default_app)
      return nil unless app
      if app == :wiki
        return [:wiki, id] if WikiApp.valid_name?(id.to_s) && !WikiApp.reserved_id?(id)
      elsif id.to_s.match?(/\A[A-Z][A-Z0-9]{1,9}-[0-9]+\z/)
        return [:ticket, id]
      end
      nil
    end

    def locate(path, qid, default_app)
      wp = [base_path(WikiApp.permalink_base), base_path(WikiApp.config['wiki_base'])].compact
      tp = [base_path(TicketApp.permalink_base), base_path(WikiApp.ticket_base)].compact
      segs = path.split('/').reject(&:empty?)
      [[:wiki, 'wiki', wp], [:ticket, 'ticket', tp]].each do |app, name, prefixes|
        prefixes.each do |pre|
          pre = pre.chomp('/')
          next unless path == pre || path.start_with?(pre + '/')
          return [app, pick_id(CGI.unescape(path[(pre.size + 1)..].to_s), qid)]
        end
        i = segs.rindex(name)
        next unless i
        return [app, pick_id(CGI.unescape(segs[i + 1..].join('/')), qid)] if segs.size - i <= 2
      end
      return [default_app, qid] if default_app && path.empty? && qid
      nil
    end

    def pick_id(rest, qid)
      rest.empty? || rest.include?('/') || rest.end_with?('.cgi') ? qid : rest
    end

    def base_path(base)
      base.to_s.sub(%r{\Ahttps?://[^/]+}i, '').then { |p| p.empty? ? nil : p }
    end

    # ---- 表示用の情報 ----

    # 呼び出し中のアプリに依らないURL（doc_url は今のアプリの index.cgi を指してしまうので使わない）
    # 「この文字列の後ろにIDを付ければ開ける」URLの前半。Board など他のアプリからも使う
    def url_prefix(app)
      case app.to_sym
      when :wiki   then WikiApp.permalink_base || '/wiki/?id='
      when :ticket then TicketApp.permalink_base || "#{WikiApp.ticket_base}?id="
      when :board  then BoardApp.permalink_base || "#{WikiApp.board_base}?id="
      end
    end

    # 一覧などを取るAPIの場所（アプリの index.cgi）
    def api_base(app)
      case app.to_sym
      when :wiki   then (b = WikiApp.config['wiki_base'].to_s.strip).empty? ? '/wiki/' : (b.end_with?('/') ? b : "#{b}/")
      when :ticket then WikiApp.ticket_base
      end
    end

    def wiki_url(id)
      url_prefix(:wiki) + id
    end

    def ticket_url(id)
      url_prefix(:ticket) + id
    end

    def board_url(id)
      url_prefix(:board) + id
    end

    def describe(app, id, where)
      if app == :wiki
        return nil unless WikiApp.doc_exists?(id)
        t = File.mtime(WikiApp.doc_path(id))
        { app: 'wiki', id: id, title: WikiApp.read_title(id), url: wiki_url(id),
          updated: t.strftime('%Y-%m-%d %H:%M'), where: where.to_s, status: WikiApp.read_status(id), t: t.to_i }
      elsif app == :board
        return nil unless BoardApp.board_exists?(id)
        t = File.mtime(BoardApp.board_path(id))
        { app: 'board', id: id, title: BoardApp.read_title(id), url: board_url(id),
          updated: t.strftime('%Y-%m-%d %H:%M'), where: where.to_s, status: '', t: t.to_i }
      else
        i = TicketApp.read_issue(id)
        return nil unless i
        { app: 'ticket', id: id, title: "#{id} #{i['title']}", url: ticket_url(id),
          updated: TicketApp.fmt_time(i['updated']), where: where.to_s, status: i['status'].to_s, t: i['updated'].to_i }
      end
    end
  end
end
