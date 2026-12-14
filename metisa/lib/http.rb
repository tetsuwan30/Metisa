# frozen_string_literal: true
require 'cgi'
require 'json'
require 'uri'

module Metisa
  # 全アプリ共通の「応答の返し方」と「書き込みリクエストの確認」。
  # 各アプリ（apps/*.rb）の send_json / send_html / post_only などは、ここに処理を任せる。
  module Http
    module_function

    def send_json(cgi, obj, status = nil, cookies = nil)
      opts = { 'type' => 'application/json; charset=utf-8', 'Cache-Control' => 'no-store' }
      opts['status'] = status if status
      opts['cookie'] = cookies if cookies
      cgi.out(opts) { JSON.generate(obj) }
    end

    def fail_json(cgi, message, status = 'BAD_REQUEST')
      send_json(cgi, { ok: false, error: message }, status)
    end

    # ヘッダー等（Metisa::UI）を差し込んだHTMLを返す
    def send_html(cgi, body, status = nil)
      opts = { 'type' => 'text/html; charset=utf-8' }
      opts['status'] = status if status
      rendered = Metisa::UI.inject(body, Metisa::Auth.current_email(cgi))
      cgi.out(opts) { rendered }
    end

    def send_redirect(cgi, location, cookies = [])
      cgi.out('status' => 'REDIRECT', 'location' => location, 'cookie' => cookies) { '' }
    end

    def html_message(title, body)
      <<~HTML
        <!DOCTYPE html><html lang="ja"><head><meta charset="utf-8"><title>#{CGI.escapeHTML(title)}</title></head>
        <body style="font-family:sans-serif;padding:2em"><h2>#{CGI.escapeHTML(title)}</h2>
        <p>#{CGI.escapeHTML(body)}</p><p><a href="?action=login">ログインし直す</a></p></body></html>
      HTML
    end

    # Origin ヘッダーが、このサイト自身であること（CSRF 対策）
    def same_origin?
      origin = ENV['HTTP_ORIGIN'].to_s
      return true if origin.empty?                      # Origin を付けないクライアント（ブラウザ以外）
      host = ENV['HTTP_HOST'].to_s
      host = ENV['SERVER_NAME'].to_s if host.empty?
      return false if host.empty?                       # 確認できないときは拒否する
      u = URI(origin)
      authority = u.port == u.default_port ? u.host.to_s : "#{u.host}:#{u.port}"
      authority.casecmp?(host)
    rescue URI::InvalidURIError
      false
    end

    # 書き込み系の処理の入口：POST かつ同一サイトでなければ、エラーを返して false
    def post_only(cgi)
      unless cgi.request_method == 'POST'
        send_json(cgi, { ok: false, error: 'POST only' }, 'METHOD_NOT_ALLOWED')
        return false
      end
      unless same_origin?
        send_json(cgi, { ok: false, error: 'forbidden origin' }, 'FORBIDDEN')
        return false
      end
      true
    end

    # <script> の中へ安全に埋め込める JSON にする（< と、行区切りの U+2028/2029 をエスケープ）
    def js_json(value)
      JSON.generate(value).gsub('<') { '\u003c' }.gsub("\u2028") { '\u2028' }.gsub("\u2029") { '\u2029' }
    end

    # 文字列を、引用符つきのJS文字列リテラルにする
    def js_literal(value)
      js_json([value.to_s])[1..-2]
    end
  end
end
