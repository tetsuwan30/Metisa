# frozen_string_literal: true
require 'cgi'
require 'json'
require 'uri'

module Metisa
  # 共通API（/api/...）。ブラウザ・各アプリの画面から共通サービスを呼ぶための入口。
  # すべてログイン必須。更新系は POST かつ同一サイトからのみ受け付ける。
  # 他のアプリ（Rubyコード）が通知などを出すときは、このAPIではなく
  # Metisa::Notifications.notify を直接呼ぶ（外部から通知を偽装できないようにするため）。
  module Api
    ENDPOINTS = [
      ['GET',  '/api/me',                 '自分のプロフィールと未読通知数'],
      ['GET',  '/api/users',              '利用者の一覧（表示名・肩書き）'],
      ['POST', '/api/profile',            '自分のプロフィール更新（name, title, bio, theme=light|dark|sepia|auto）'],
      ['GET',  '/api/notifications',      '通知の一覧（unread=1 で未読のみ、limit）'],
      ['POST', '/api/notifications/read', '既読にする（ids=ID,ID または all=1）'],
      ['POST', '/api/notifications/clear', '既読の通知を削除'],
      ['GET',  '/api/watch',              'ウォッチ状態（app=wiki|board|ticket, id）'],
      ['POST', '/api/watch',              'ウォッチの設定（app, id, on=1 でウォッチ / 0 で解除）'],
      ['GET',  '/api/watches',            '自分のウォッチ一覧'],
      ['GET',  '/api/search',             '横断検索（q, app=wiki,ticket,db,board, limit）']
    ].freeze

    module_function

    def send_json(cgi, obj, status = nil)
      opts = { 'type' => 'application/json; charset=utf-8', 'Cache-Control' => 'no-store' }
      opts['status'] = status if status
      cgi.out(opts) { JSON.generate(obj) }
    end

    def fail_json(cgi, message, status)
      send_json(cgi, { ok: false, error: message }, status)
    end

    def same_origin?
      origin = ENV['HTTP_ORIGIN'].to_s
      return true if origin.empty?
      host = ENV['HTTP_HOST'].to_s
      host = ENV['SERVER_NAME'].to_s if host.empty?
      return false if host.empty?
      u = URI(origin)
      authority = u.port == u.default_port ? u.host.to_s : "#{u.host}:#{u.port}"
      authority.casecmp?(host)
    rescue URI::InvalidURIError
      false
    end

    # POST かつ同一サイトであること
    def post_ok?(cgi)
      unless cgi.request_method == 'POST'
        fail_json(cgi, 'POST only', 'METHOD_NOT_ALLOWED')
        return false
      end
      unless same_origin?
        fail_json(cgi, 'forbidden origin', 'FORBIDDEN')
        return false
      end
      true
    end

    def get_ok?(cgi)
      return true if %w[GET HEAD].include?(cgi.request_method)
      fail_json(cgi, 'GET only', 'METHOD_NOT_ALLOWED')
      false
    end

    def list_param(value)
      value.to_s.split(',').map(&:strip).reject(&:empty?)
    end

    # segments は /api/ 以降の部分（例: ['notifications', 'read']）
    def dispatch(cgi, segments)
      email = Metisa::Auth.current_email(cgi)
      return fail_json(cgi, 'login required', '401 Unauthorized') unless email

      case segments.join('/')
      when ''
        send_json(cgi, { ok: true, endpoints: ENDPOINTS.map { |m, p, d| { method: m, path: p, description: d } } })
      when 'me'
        return unless get_ok?(cgi)
        send_json(cgi, { ok: true, me: Metisa::Users.public_view(email), unread: Metisa::Notifications.unread_count(email) })
      when 'users'
        return unless get_ok?(cgi)
        send_json(cgi, { ok: true, users: Metisa::Users.all })
      when 'profile'
        return unless post_ok?(cgi)
        attrs = {}
        %w[name title bio theme].each { |k| attrs[k] = cgi[k].to_s if cgi.params.key?(k) }
        profile, error = Metisa::Users.update(email, attrs)
        return fail_json(cgi, error, 'BAD_REQUEST') if error
        send_json(cgi, { ok: true, me: Metisa::Users.public_view(profile['email']) })
      when 'notifications'
        return unless get_ok?(cgi)
        items = Metisa::Notifications.list(email, limit: cgi['limit'].to_s.empty? ? 50 : cgi['limit'].to_i,
                                                  unread_only: cgi['unread'].to_s == '1')
        send_json(cgi, { ok: true, unread: Metisa::Notifications.unread_count(email), notifications: items })
      when 'notifications/read'
        return unless post_ok?(cgi)
        n = if cgi['all'].to_s == '1'
              Metisa::Notifications.mark_read(email, nil)
            else
              ids = list_param(cgi['ids'])
              return fail_json(cgi, 'ids または all=1 を指定してください', 'BAD_REQUEST') if ids.empty?
              Metisa::Notifications.mark_read(email, ids)
            end
        send_json(cgi, { ok: true, changed: n, unread: Metisa::Notifications.unread_count(email) })
      when 'notifications/clear'
        return unless post_ok?(cgi)
        send_json(cgi, { ok: true, removed: Metisa::Notifications.clear_read(email) })
      when 'watch'
        app = cgi['app'].to_s
        id = cgi['id'].to_s
        if cgi.request_method == 'POST'
          return unless post_ok?(cgi)
          ok, error = Metisa::Watches.set(email, app, id, cgi['on'].to_s != '0')
          return fail_json(cgi, error, 'BAD_REQUEST') unless ok
        else
          return unless get_ok?(cgi)
          return fail_json(cgi, 'not found', 'NOT_FOUND') unless Metisa::Watches.exists?(app, id)
        end
        send_json(cgi, { ok: true, app: app, id: id, watching: Metisa::Watches.watching?(email, app, id),
                         watchers: Metisa::Watches.watcher_count(app, id) })
      when 'watches'
        return unless get_ok?(cgi)
        send_json(cgi, { ok: true, watches: Metisa::Watches.list(email) })
      when 'search'
        return unless get_ok?(cgi)
        limit = cgi['limit'].to_s.empty? ? Metisa::Search::DEFAULT_LIMIT : cgi['limit'].to_i
        send_json(cgi, { ok: true }.merge(Metisa::Search.run(cgi['q'], apps: list_param(cgi['app']), limit: limit)))
      else
        fail_json(cgi, 'not found', 'NOT_FOUND')
      end
    end
  end
end
