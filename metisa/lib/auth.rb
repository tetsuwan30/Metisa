# frozen_string_literal: true
require 'cgi'
require 'json'
require 'openssl'
require 'securerandom'
require 'net/http'
require 'uri'

module Metisa
  module Auth
    SESSION_COOKIE = 'metisa_session'
    STATE_COOKIE   = 'metisa_oauth_state'
    RETURN_COOKIE  = 'metisa_return'
    SESSION_TTL    = 12 * 60 * 60
    STATE_TTL      = 10 * 60

    module_function

    def config
      Metisa::Config.load
    end

    def config_problem
      c = config
      missing = %w[google_client_id google_client_secret redirect_uri].select { |key| c[key].to_s.strip.empty? }
      return 'Google OAuthの設定が不足しています: ' + missing.join(', ') unless missing.empty?
      return 'session_secret は32文字以上にしてください。' if c['session_secret'].to_s.length < 32
      return 'allowed_emails に利用を許可するメールアドレスを設定してください。' if Array(c['allowed_emails']).empty?
      nil
    rescue Errno::ENOENT, JSON::ParserError
      'config/config.json が見つからないか、JSONとして読めません。'
    end

    def allowed?(email)
      value = email.to_s.strip.downcase
      return false if value.empty?
      Array(config['allowed_emails']).map { |item| item.to_s.strip.downcase }.include?(value)
    end

    def sign(data)
      OpenSSL::HMAC.hexdigest('SHA256', config['session_secret'].to_s, data)
    end

    def secure_equal?(left, right)
      a = left.to_s
      b = right.to_s
      return false unless a.bytesize == b.bytesize
      diff = 0
      a.bytes.zip(b.bytes) { |x, y| diff |= (x ^ y) }
      diff.zero?
    end

    def make_token(payload)
      body = JSON.generate(payload).unpack1('H*')
      body + '.' + sign(body)
    end

    def read_token(token)
      return nil unless token.to_s.include?('.')
      body, mac = token.to_s.split('.', 2)
      return nil unless secure_equal?(sign(body), mac)
      JSON.parse([body].pack('H*'))
    rescue JSON::ParserError, ArgumentError
      nil
    end

    def current_email(cgi)
      token = Array(cgi.cookies[SESSION_COOKIE]).first
      payload = read_token(token)
      return nil unless payload.is_a?(Hash) && payload['exp'].to_i > Time.now.to_i
      email = payload['email'].to_s
      allowed?(email) ? email : nil
    end

    def cookie(name, value, expires)
      CGI::Cookie.new('name' => name, 'value' => value, 'path' => '/',
                      'secure' => true, 'httponly' => true, 'expires' => expires)
    end

    def redirect(cgi, location, cookies = [])
      cgi.out('status' => 'REDIRECT', 'location' => location, 'cookie' => cookies) { '' }
    end

    def safe_return_path(value)
      path = value.to_s
      return '/' unless path.start_with?('/') && !path.start_with?('//')
      return path if path.match?(%r{\A/(wiki|ticket|db|board|search|notifications|profile)(/|\?|\z)})
      '/'
    end

    def login(cgi)
      state = SecureRandom.hex(24)
      params = {
        client_id: config['google_client_id'],
        redirect_uri: config['redirect_uri'],
        response_type: 'code', scope: 'openid email', state: state,
        prompt: 'select_account'
      }
      url = 'https://accounts.google.com/o/oauth2/v2/auth?' + URI.encode_www_form(params)
      request_uri = ENV['REQUEST_URI'].to_s
      request_uri = '/' if request_uri.empty?
      # action=login を除去して、ログイン前に開いていた画面へ戻す
      path, query = request_uri.split('?', 2)
      pairs = CGI.parse(query.to_s).reject { |key, _| key == 'action' }
      return_path = path.to_s
      encoded = URI.encode_www_form(pairs.flat_map { |key, values| values.map { |v| [key, v] } })
      return_path += '?' + encoded unless encoded.empty?
      return_path = safe_return_path(return_path)
      cookies = [cookie(STATE_COOKIE, state, Time.now + STATE_TTL),
                 cookie(RETURN_COOKIE, return_path, Time.now + STATE_TTL)]
      redirect(cgi, url, cookies)
    end

    def exchange_code(code)
      response = Net::HTTP.post_form(URI('https://oauth2.googleapis.com/token'),
        'code' => code,
        'client_id' => config['google_client_id'],
        'client_secret' => config['google_client_secret'],
        'redirect_uri' => config['redirect_uri'],
        'grant_type' => 'authorization_code')
      raise "Google token exchange failed (#{response.code})" unless response.is_a?(Net::HTTPSuccess)
      JSON.parse(response.body)['access_token']
    end

    def verified_email(access_token)
      uri = URI('https://openidconnect.googleapis.com/v1/userinfo')
      request = Net::HTTP::Get.new(uri)
      request['Authorization'] = "Bearer #{access_token}"
      response = Net::HTTP.start(uri.host, uri.port, use_ssl: true) { |http| http.request(request) }
      raise "Google userinfo failed (#{response.code})" unless response.is_a?(Net::HTTPSuccess)
      info = JSON.parse(response.body)
      info['email_verified'] == true ? info['email'].to_s : nil
    end

    def callback(cgi)
      expected = Array(cgi.cookies[STATE_COOKIE]).first.to_s
      clear_state = cookie(STATE_COOKIE, '', Time.at(0))
      clear_return = cookie(RETURN_COOKIE, '', Time.at(0))
      unless !expected.empty? && secure_equal?(expected, cgi['state'].to_s) && !cgi['code'].to_s.empty?
        return error_page(cgi, 'ログインを確認できませんでした', '認証状態が一致しません。最初からやり直してください。', '403 Forbidden', [clear_state, clear_return])
      end
      email = verified_email(exchange_code(cgi['code'].to_s))
      unless allowed?(email)
        return error_page(cgi, 'アクセス権がありません', 'このGoogleアカウントはMetisaの利用を許可されていません。', '403 Forbidden', [clear_state, clear_return])
      end
      Metisa::Users.touch_login(email)   # 初回ログインならプロフィールを作成し、最終ログインを記録
      session = make_token('email' => email, 'exp' => Time.now.to_i + SESSION_TTL)
      dest = safe_return_path(Array(cgi.cookies[RETURN_COOKIE]).first)
      redirect(cgi, dest, [cookie(SESSION_COOKIE, session, Time.now + SESSION_TTL), clear_state, clear_return])
    rescue StandardError => e
      warn "[metisa auth] #{e.class}: #{e.message}"
      error_page(cgi, 'ログインに失敗しました', '時間をおいて再度お試しください。', '500 Internal Server Error', [clear_state, clear_return])
    end

    def logout(cgi)
      redirect(cgi, '/', [cookie(SESSION_COOKIE, '', Time.at(0))])
    end

    def error_page(cgi, title, message, status, cookies = [])
      body = '<!doctype html><html lang="ja"><head><meta charset="utf-8">' + Metisa::UI.icon_tags + '<title>' + CGI.escapeHTML(title) +
        '</title></head><body style="font-family:sans-serif;padding:2em"><h2>' + CGI.escapeHTML(title) +
        '</h2><p>' + CGI.escapeHTML(message) + '</p><p><a href="/">Metisaトップへ</a></p></body></html>'
      options = { 'type' => 'text/html; charset=utf-8', 'status' => status }
      options['cookie'] = cookies unless cookies.empty?
      cgi.out(options) { body }
    end
  end
end
