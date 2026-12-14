# frozen_string_literal: true
require 'json'
require 'securerandom'
require 'fileutils'

module Metisa
  # 変更履歴（版）の保存。wiki（本文=html）と board（本文=json）が、同じ形式で使う。
  #   <dir>/<ID>/<版ID>.<ext>   本文
  #   <dir>/<ID>/<版ID>.meta    {title, by, at, bytes, note}
  # 版IDは日時から作るので、名前順＝時間順。max を超えたら古い版から消す。
  class Revisions
    def initialize(dir, ext:, max:)
      @dir = dir
      @ext = ext
      @max = max
    end

    def dir_for(id)
      File.join(@dir, id)
    end

    # 版ID の一覧（古い順）
    def ids(id)
      Dir.glob(File.join(dir_for(id), "*.#{@ext}"))
         .map { |f| File.basename(f, ".#{@ext}") }
         .select { |r| Input.valid_name?(r) }
         .sort
    end

    def meta(id, rev)
      JSON.parse(File.read(File.join(dir_for(id), "#{rev}.meta"), encoding: 'utf-8'))
    rescue StandardError
      {}
    end

    def exist?(id, rev)
      Input.valid_name?(rev) && File.file?(File.join(dir_for(id), "#{rev}.#{@ext}"))
    end

    def body(id, rev)
      File.read(File.join(dir_for(id), "#{rev}.#{@ext}"), encoding: 'utf-8')
    end

    # 直前の版と同じ（本文もタイトルも）なら保存せず nil。保存したら版IDを返す
    def snapshot(id, title, content, by, at: Time.now, note: nil)
      Dir.mkdir(@dir, 0o700) unless Dir.exist?(@dir)
      dir = dir_for(id)
      Dir.mkdir(dir, 0o700) unless Dir.exist?(dir)

      if (last = ids(id).last)
        return nil if body(id, last) == content && meta(id, last)['title'] == title
      end

      rev  = at.strftime('%Y%m%d%H%M%S') + format('%06d', at.usec) + '-' + SecureRandom.hex(2)
      info = { 'title' => title, 'by' => by.to_s, 'at' => at.strftime('%Y-%m-%d %H:%M:%S'),
               'bytes' => content.bytesize, 'note' => note.to_s }
      File.write(File.join(dir, "#{rev}.#{@ext}"), content)
      File.write(File.join(dir, "#{rev}.meta"), JSON.generate(info))
      File.chmod(0o600, File.join(dir, "#{rev}.#{@ext}"), File.join(dir, "#{rev}.meta"))

      revs = ids(id)
      revs.first([revs.length - @max, 0].max).each do |old|
        File.delete(File.join(dir, "#{old}.#{@ext}")) rescue nil
        File.delete(File.join(dir, "#{old}.meta")) rescue nil
      end
      rev
    end

    # 履歴の一覧（新しい順）。画面の「履歴」ダイアログ用
    def list(id)
      ids(id).reverse.map do |rev|
        m = meta(id, rev)
        { rev: rev, title: m['title'].to_s, by: m['by'].to_s, at: m['at'].to_s, bytes: m['bytes'].to_i, note: m['note'].to_s }
      end
    end
  end
end
