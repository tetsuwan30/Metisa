# frozen_string_literal: true
require 'json'
require 'digest'

module Metisa
  # ウォッチ（共通サービス）。Wiki ページ・Board・Ticket を「見守る」と、更新やコメントの通知が届く。
  # 保存先: data/common/watches/<メールのSHA256先頭32桁>.json（ユーザーごと。"app:id" の配列）
  module Watches
    DIR = File.join(Metisa::Config::ROOT, 'data', 'common', 'watches')
    MAX_ITEMS = 500
    APPS = %w[wiki board ticket].freeze
    ID_RE = {
      'wiki' => /\A[A-Za-z0-9_\-]{1,50}\z/,
      'board' => /\A[A-Za-z0-9_\-]{1,50}\z/,
      'ticket' => /\A[A-Z][A-Z0-9]{1,9}-\d+\z/
    }.freeze

    module_function

    def path(email)
      File.join(DIR, Digest::SHA256.hexdigest(Metisa::Users.normalize(email))[0, 32] + '.json')
    end

    def key(app, id)
      "#{app}:#{id}"
    end

    def valid_target?(app, id)
      APPS.include?(app.to_s) && ID_RE[app.to_s].match?(id.to_s)
    end

    # 実在するか（存在しないものはウォッチさせない）
    def exists?(app, id)
      return false unless valid_target?(app, id)
      case app.to_s
      when 'wiki' then WikiApp.doc_exists?(id)
      when 'board' then BoardApp.board_exists?(id)
      when 'ticket' then !TicketApp.read_issue(id).nil?
      else false
      end
    end

    def title(app, id)
      case app.to_s
      when 'wiki' then WikiApp.read_title(id)
      when 'board' then BoardApp.read_title(id)
      when 'ticket' then (i = TicketApp.read_issue(id)) ? "#{id} #{i['title']}" : id
      else id
      end
    end

    def url(app, id)
      "/#{app}/#{id}"
    end

    def load_keys(email)
      data = Metisa::Storage.read_json(path(email), {})
      keys = data.is_a?(Hash) ? data['items'] : nil
      keys.is_a?(Array) ? keys.select { |k| k.is_a?(String) } : []
    end

    def watching?(email, app, id)
      load_keys(email).include?(key(app, id))
    end

    # on=true でウォッチ、false で解除。戻り値は [成功, エラー文]
    def set(email, app, id, on)
      return [false, 'ウォッチできない対象です'] unless exists?(app, id)
      k = key(app, id)
      Metisa::Storage.with_lock(path(email) + '.lock') do
        keys = load_keys(email)
        if on
          return [false, "ウォッチは#{MAX_ITEMS}件までです"] if !keys.include?(k) && keys.size >= MAX_ITEMS
          keys << k unless keys.include?(k)
        else
          keys.delete(k)
        end
        Metisa::Storage.write_json(path(email), { 'items' => keys })
      end
      [true, nil]
    end

    # 作成者を最初のウォッチャーにする（失敗しても呼び出し元を止めない）
    def auto_watch(email, app, id)
      set(email, app, id, true)
    rescue StandardError => e
      warn "[metisa watches] #{e.class}: #{e.message}"
    end

    def watchers(app, id)
      k = key(app, id)
      Array(Metisa::Config.load['allowed_emails']).map { |e| Metisa::Users.normalize(e) }.uniq.select { |e| load_keys(e).include?(k) }
    end

    def watcher_count(app, id)
      watchers(app, id).size
    end

    # 自分のウォッチ一覧（消えた対象は除く）
    def list(email)
      load_keys(email).map do |k|
        app, id = k.split(':', 2)
        next nil unless exists?(app, id)
        { app: app, id: id, title: title(app, id), url: url(app, id) }
      end.compact
    end

    # ウォッチ中の人へ通知（actor 本人は除く）。extra は「ウォッチしていなくても送る人」
    def notify(app, id, type:, title:, body: '', actor: '', extra: [], coalesce: false)
      to = (watchers(app, id) + Array(extra)).map { |e| Metisa::Users.normalize(e) }.reject(&:empty?).uniq
      Metisa::Notifications.notify_many(to, type: type, app: app, title: title, body: body, url: url(app, id),
                                            actor: actor, coalesce: coalesce)
    rescue StandardError => e
      warn "[metisa watches] #{e.class}: #{e.message}"
      0
    end
  end
end
