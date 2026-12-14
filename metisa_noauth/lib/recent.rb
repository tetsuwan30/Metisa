# frozen_string_literal: true
require 'uri'

module Metisa
  # 最近の更新（アプリ横断・共通サービス）。Wiki / Ticket / DB / Board の保存ファイルから、更新が新しい順に集める。
  # 索引は持たない（Search / Links と同じ方針）。アプリごとに新しいものだけ読んで軽くしている。
  module Recent
    LIMIT   = 30
    PER_APP = 20
    APPS    = %w[wiki ticket db board].freeze

    module_function

    # => [{ app:, kind:, title:, sub:, url:, t: (epoch) }, ...] 新しい順
    def list(limit = LIMIT)
      rows = []
      APPS.each do |app|
        begin
          rows.concat(send(app))
        rescue StandardError => e
          warn "[metisa recent] #{app}: #{e.class}: #{e.message}"
        end
      end
      rows.sort_by { |r| -r[:t] }.first(limit)
    end

    def newest(files)
      files.sort_by { |_, t| -t }.first(PER_APP)
    end

    def wiki
      files = Dir.glob(File.join(WikiApp::DATA_DIR, '*.html')).map { |f| [f, File.mtime(f).to_i] }
      files = files.select do |f, _|
        id = File.basename(f, '.html')
        WikiApp.valid_name?(id) && !WikiApp.reserved_id?(id)
      end
      newest(files).map do |f, t|
        id = File.basename(f, '.html')
        { app: 'wiki', kind: 'ページ', title: WikiApp.read_title(id), sub: '', url: "/wiki/#{id}", t: t }
      end
    end

    def ticket
      all = TicketApp.all_issues.map { |i| [i, i['updated'].to_i] }
      all.sort_by { |_, t| -t }.first(PER_APP).map do |i, t|
        { app: 'ticket', kind: 'チケット', title: "#{i['id']} #{i['title']}", sub: '', url: "/ticket/#{i['id']}", t: t }
      end
    end

    def board
      files = Dir.glob(File.join(BoardApp::DATA_DIR, '*.json')).map { |f| [f, File.mtime(f).to_i] }
      files = files.select { |f, _| BoardApp.valid_name?(File.basename(f, '.json')) }
      newest(files).map do |f, t|
        id = File.basename(f, '.json')
        { app: 'board', kind: 'ボード', title: BoardApp.read_title(id), sub: '', url: "/board/#{id}", t: t }
      end
    end

    def db
      files = []
      DbApp.list_schemas.each do |s|
        DbApp.list_objects(s).each do |o|
          DbApp.item_ids(s, o).each { |id| files << [[s, o, id], File.mtime(DbApp.item_path(s, o, id)).to_i] }
        end
      end
      newest(files).map do |(s, o, id), t|
        it = DbApp.read_item(s, o, id)
        next nil unless it
        sm = DbApp.read_json(DbApp.schema_meta_path(s), {})
        om = DbApp.read_json(DbApp.objects_meta_path(s, o), {})
        first = Array(om['fields']).map { |f| it['elements'].is_a?(Hash) ? it['elements'][f['key']] : nil }.find { |v| !v.nil? && v.to_s.strip != '' }
        title = (first.is_a?(Array) ? first.join(', ') : first).to_s[0, 80]
        label = [sm['title'].to_s.empty? ? s : sm['title'], om['title'].to_s.empty? ? o : om['title']].join(' / ')
        { app: 'db', kind: 'データ', title: title.empty? ? id : title, sub: label,
          url: "/db/?#{URI.encode_www_form('s' => s, 'o' => o, 'id' => id)}", t: t }
      end.compact
    end
  end
end
