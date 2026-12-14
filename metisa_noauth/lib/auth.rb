# frozen_string_literal: true
require 'cgi'
require 'json'
require 'openssl'
require 'securerandom'
require 'net/http'
require 'uri'
require 'base64'

module Metisa
  module Auth
    SESSION_COOKIE = 'metisa_session'
    STATE_COOKIE   = 'metisa_oauth_state'
    NONCE_COOKIE   = 'metisa_oauth_nonce'
    RETURN_COOKIE  = 'metisa_return'
    GUID_RE        = /\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z/i
    SESSION_TTL    = 12 * 60 * 60
    STATE_TTL      = 10 * 60

    module_function

    def config
      Metisa::Config.load
    end

    def present?(key)
      !config[key].to_s.strip.empty?
    end

    def google?
      present?('google_client_id') && present?('google_client_secret')
    end

    def entra?
      present?('entra_tenant_id') && present?('entra_client_id') && present?('entra_client_secret')
    end

    # ログインに使える認証：[[キー, 表示名], …]
    def providers
      list = []
      list << ['google', 'Googleアカウント'] if google?
      list << ['entra', 'Microsoft（Entra ID）'] if entra?
      list
    end

    # 認証なし（config.json の "auth_mode": "none"）。自分専用の環境（コンテナ版・ローカル）向け。誰でも、1人のユーザーとして使える
    def none?
      config['auth_mode'] == 'none'
    end

    def config_problem
      return nil if none?
      c = config
      return 'Google（google_client_id, google_client_secret）か Entra ID（entra_tenant_id, entra_client_id, entra_client_secret）の設定が必要です。' if providers.empty?
      return 'redirect_uri が設定されていません。' if c['redirect_uri'].to_s.strip.empty?
      if entra? && !c['entra_tenant_id'].to_s.strip.match?(GUID_RE)
        return 'entra_tenant_id は、ディレクトリ（テナント）IDのGUIDを設定してください（common・organizationsは使えません）。'
      end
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
      return config['single_user_email'] if none?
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

    def login_url(provider)
      request_uri = ENV['REQUEST_URI'].to_s
      request_uri = '/' if request_uri.empty?
      path, query = request_uri.split('?', 2)
      pairs = CGI.parse(query.to_s)
      pairs['action'] = ['login']
      pairs['provider'] = [provider]
      path.to_s + '?' + URI.encode_www_form(pairs.flat_map { |key, values| values.map { |v| [key, v] } })
    end

    # 認証が複数あるとき、どちらでログインするかを選ぶ画面
    def chooser(cgi)
      buttons = providers.map do |key, label|
        '<p><a class="b" href="' + CGI.escapeHTML(login_url(key)) + '">' + CGI.escapeHTML(label) + 'でログイン</a></p>'
      end.join
      body = '<!doctype html><html lang="ja"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">' + Metisa::UI.icon_tags +
        '<title>ログイン</title><style>body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#f7f7f8;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;color:#25282d}' +
        'main{text-align:center;padding:24px}h1{font-size:26px;margin:0 0 20px}.b{display:inline-block;min-width:240px;padding:11px 22px;background:#fff;border:1px solid #d9dce0;border-radius:99px;color:inherit;text-decoration:none;font-weight:650}.b:hover{border-color:#8f959d}</style></head>' +
        '<body><main><h1>Metisa</h1>' + buttons + '</main></body></html>'
      cgi.out('type' => 'text/html; charset=utf-8') { body }
    end

    def login(cgi)
      return redirect(cgi, '/') if none?
      provider = cgi['provider'].to_s
      provider = providers.first[0] if provider.empty? && providers.size == 1
      return chooser(cgi) if provider.empty?
      return error_page(cgi, 'ログインできません', 'この認証方法は設定されていません。', '400 Bad Request') unless providers.any? { |key, _| key == provider }
      state = (provider == 'entra' ? 'e' : 'g') + SecureRandom.hex(24)   # 先頭1文字で、戻ってきたときの認証を見分ける
      nonce = SecureRandom.hex(16)
      if provider == 'entra'
        params = {
          client_id: config['entra_client_id'], redirect_uri: config['redirect_uri'],
          response_type: 'code', response_mode: 'query', scope: 'openid email profile',
          state: state, nonce: nonce, prompt: 'select_account'
        }
        url = "https://login.microsoftonline.com/#{config['entra_tenant_id'].to_s.strip}/oauth2/v2.0/authorize?" + URI.encode_www_form(params)
      else
        params = {
          client_id: config['google_client_id'],
          redirect_uri: config['redirect_uri'],
          response_type: 'code', scope: 'openid email', state: state,
          prompt: 'select_account'
        }
        url = 'https://accounts.google.com/o/oauth2/v2/auth?' + URI.encode_www_form(params)
      end
      request_uri = ENV['REQUEST_URI'].to_s
      request_uri = '/' if request_uri.empty?
      # action=login・provider を除去して、ログイン前に開いていた画面へ戻す
      path, query = request_uri.split('?', 2)
      pairs = CGI.parse(query.to_s).reject { |key, _| key == 'action' || key == 'provider' }
      return_path = path.to_s
      encoded = URI.encode_www_form(pairs.flat_map { |key, values| values.map { |v| [key, v] } })
      return_path += '?' + encoded unless encoded.empty?
      return_path = safe_return_path(return_path)
      cookies = [cookie(STATE_COOKIE, state, Time.now + STATE_TTL),
                 cookie(RETURN_COOKIE, return_path, Time.now + STATE_TTL)]
      cookies << cookie(NONCE_COOKIE, nonce, Time.now + STATE_TTL) if provider == "entra"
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

    # Entra ID：認可コードをトークンエンドポイント（TLS・クライアントシークレット付き）で直接交換して受け取った id_token の内容を検証し、メールアドレスを返す。
    # （この経路で受け取った id_token は、OpenID Connect の仕様上、署名の検証を省略できる）
    def entra_email(code, nonce)
      tenant = config['entra_tenant_id'].to_s.strip
      response = Net::HTTP.post_form(URI("#{entra_base}/#{tenant}/oauth2/v2.0/token"),
        'code' => code,
        'client_id' => config['entra_client_id'],
        'client_secret' => config['entra_client_secret'],
        'redirect_uri' => config['redirect_uri'],
        'grant_type' => 'authorization_code',
        'scope' => 'openid email profile')
      raise "Entra token exchange failed (#{response.code})" unless response.is_a?(Net::HTTPSuccess)
      id_token = JSON.parse(response.body)['id_token'].to_s
      claims = JSON.parse(Base64.urlsafe_decode64(id_token.split('.')[1].to_s))
      raise 'Entra id_token: aud mismatch' unless claims['aud'] == config['entra_client_id']
      raise 'Entra id_token: tenant mismatch' unless claims['tid'].to_s.downcase == tenant.downcase
      raise 'Entra id_token: iss mismatch' unless claims['iss'].to_s.downcase == "https://login.microsoftonline.com/#{tenant.downcase}/v2.0"
      raise 'Entra id_token: expired' unless claims['exp'].to_i > Time.now.to_i
      raise 'Entra id_token: nonce mismatch' unless !nonce.to_s.empty? && secure_equal?(nonce, claims['nonce'].to_s)
      [claims['email'], claims['preferred_username']].map { |v| v.to_s.strip }.find { |v| v.include?('@') }.to_s
    end

    def entra_base
      'https://login.microsoftonline.com'
    end

    def callback(cgi)
      return redirect(cgi, '/') if none?
      expected = Array(cgi.cookies[STATE_COOKIE]).first.to_s
      clear_state = cookie(STATE_COOKIE, '', Time.at(0))
      clear_return = cookie(RETURN_COOKIE, '', Time.at(0))
      clear_nonce = cookie(NONCE_COOKIE, '', Time.at(0))
      unless !expected.empty? && secure_equal?(expected, cgi['state'].to_s) && !cgi['code'].to_s.empty?
        return error_page(cgi, 'ログインを確認できませんでした', '認証状態が一致しません。最初からやり直してください。', '403 Forbidden', [clear_state, clear_return, clear_nonce])
      end
      if expected.start_with?('e')
        return error_page(cgi, 'ログインできません', 'この認証方法は設定されていません。', '400 Bad Request', [clear_state, clear_return, clear_nonce]) unless entra?
        email = entra_email(cgi['code'].to_s, Array(cgi.cookies[NONCE_COOKIE]).first)
        label = 'Microsoft（Entra ID）'
      else
        email = verified_email(exchange_code(cgi['code'].to_s))
        label = 'Google'
      end
      unless allowed?(email)
        return error_page(cgi, 'アクセス権がありません', "この#{label}アカウントはMetisaの利用を許可されていません。", '403 Forbidden', [clear_state, clear_return, clear_nonce])
      end
      Metisa::Users.touch_login(email)   # 初回ログインならプロフィールを作成し、最終ログインを記録
      session = make_token('email' => email, 'exp' => Time.now.to_i + SESSION_TTL)
      dest = safe_return_path(Array(cgi.cookies[RETURN_COOKIE]).first)
      redirect(cgi, dest, [cookie(SESSION_COOKIE, session, Time.now + SESSION_TTL), clear_state, clear_return, clear_nonce])
    rescue StandardError => e
      warn "[metisa auth] #{e.class}: #{e.message}"
      error_page(cgi, 'ログインに失敗しました', '時間をおいて再度お試しください。', '500 Internal Server Error', [clear_state, clear_return, clear_nonce])
    end

    def logout(cgi)
      return redirect(cgi, '/') if none?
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
