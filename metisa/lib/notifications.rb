# frozen_string_literal: true
require 'json'
require 'digest'
require 'securerandom'

module Metisa
  # 通知管理（共通サービス）。各アプリは Metisa::Notifications.notify を呼ぶだけでよい。
  # 保存先: data/common/notifications/<メールのSHA256先頭32桁>.json（ユーザーごとに1ファイル）
  module Notifications
    DIR = File.join(Metisa::Config::ROOT, 'data', 'common', 'notifications')
    MAX_ITEMS = 200
    TITLE_MAX = 200
    BODY_MAX  = 300
    APPS = %w[wiki ticket db board system].freeze

    module_function

    def path(email)
      File.join(DIR, Digest::SHA256.hexdigest(Metisa::Users.normalize(email))[0, 32] + '.json')
    end

    def lock_path(email)
      path(email) + '.lock'
    end

    def clip(raw, max)
      raw.to_s.dup.force_encoding('UTF-8').scrub.gsub(/[[:cntrl:]]+/, ' ').strip[0, max].to_s
    end

    # coalesce: true なら、同じ type・url の未読があれば置き換える
    # 通知先は相対パスのみ（外部URLへの誘導を防ぐ）
    def safe_url(value)
      u = value.to_s
      u.start_with?('/') && !u.start_with?('//') && !u.include?("\n") ? u : '/'
    end

    def load_items(email)
      data = Metisa::Storage.read_json(path(email), {})
      items = data.is_a?(Hash) ? data['items'] : nil
      items.is_a?(Array) ? items.select { |i| i.is_a?(Hash) } : []
    end

    # 1人に通知する。本人の操作による通知（to == actor）や、許可されていない宛先は作らない。
    # 通知の失敗で呼び出し元の処理を止めないよう、例外は握りつぶして false を返す。
    def notify(to:, type:, app:, title:, body: '', url: '/', actor: '', coalesce: false)
      target = Metisa::Users.normalize(to)
      return false if target.empty? || target == Metisa::Users.normalize(actor)
      return false unless Metisa::Auth.allowed?(target)
      item = { 'id' => SecureRandom.hex(8), 'type' => clip(type, 40), 'app' => APPS.include?(app.to_s) ? app.to_s : 'system',
               'title' => clip(title, TITLE_MAX), 'body' => clip(body, BODY_MAX), 'url' => safe_url(url),
               'actor' => Metisa::Users.normalize(actor), 'at' => Time.now.to_i, 'read' => false }
      Metisa::Storage.with_lock(lock_path(target)) do
        items = load_items(target)
        # 保存のたびに通知が溜まらないよう、同じ対象の未読の通知は1件にまとめて新しくする
        if coalesce
          dup = items.find { |i| i['read'] != true && i['type'] == item['type'] && i['url'] == item['url'] }
          items.delete(dup) if dup
        end
        items.unshift(item)
        Metisa::Storage.write_json(path(target), { 'items' => items.first(MAX_ITEMS) })
      end
      true
    rescue StandardError => e
      warn "[metisa notifications] #{e.class}: #{e.message}"
      false
    end

    # 複数の宛先へ（重複と本人は除く）
    def notify_many(recipients, **opts)
      Array(recipients).map { |r| Metisa::Users.normalize(r) }.reject(&:empty?).uniq.count { |r| notify(to: r, **opts) }
    end

    def fmt_time(t)
      Time.at(t.to_i).strftime('%Y-%m-%d %H:%M')
    end

    def view(item)
      { id: item['id'], type: item['type'].to_s, app: item['app'].to_s, title: item['title'].to_s,
        body: item['body'].to_s, url: item['url'].to_s, actor: item['actor'].to_s,
        actor_name: item['actor'].to_s.empty? ? '' : Metisa::Users.display_name(item['actor']),
        at: fmt_time(item['at']), read: item['read'] == true }
    end

    def list(email, limit: 50, unread_only: false)
      items = load_items(email)
      items = items.reject { |i| i['read'] == true } if unread_only
      items.first(limit.to_i.clamp(1, MAX_ITEMS)).map { |i| view(i) }
    end

    def unread_count(email)
      load_items(email).count { |i| i['read'] != true }
    end

    # ids が nil なら全件を既読にする。戻り値は既読にした件数
    def mark_read(email, ids = nil)
      want = ids.nil? ? nil : Array(ids).map(&:to_s)
      changed = 0
      Metisa::Storage.with_lock(lock_path(email)) do
        items = load_items(email)
        items.each do |i|
          next if i['read'] == true
          next unless want.nil? || want.include?(i['id'])
          i['read'] = true
          changed += 1
        end
        Metisa::Storage.write_json(path(email), { 'items' => items }) if changed.positive?
      end
      changed
    end

    # 既読の通知を削除する
    def clear_read(email)
      removed = 0
      Metisa::Storage.with_lock(lock_path(email)) do
        items = load_items(email)
        kept = items.reject { |i| i['read'] == true }
        removed = items.size - kept.size
        Metisa::Storage.write_json(path(email), { 'items' => kept }) if removed.positive?
      end
      removed
    end
  end
end
