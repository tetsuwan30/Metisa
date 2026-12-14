# frozen_string_literal: true
require 'json'
require 'digest'

module Metisa
  # ユーザー情報・プロフィール（共通サービス）。
  # 認証（誰がログインできるか）は config.json の allowed_emails が正で、
  # ここは「表示名・肩書き・自己紹介」など人に見せる情報だけを持つ。
  # 保存先: data/common/users/<メールのSHA256先頭32桁>.json
  module Users
    DIR = File.join(Metisa::Config::ROOT, 'data', 'common', 'users')
    LOCK = File.join(Metisa::Config::ROOT, 'data', 'common', 'users.lock')
    NAME_MAX  = 40
    TITLE_MAX = 60
    BIO_MAX   = 500
    # 表示テーマ（画面全体の見た目）。auto は端末の設定（ライト／ダーク）に合わせる
    # 先頭の3つは明暗のテーマ、'light' 以降の16個は色のテーマ（lib/ui.rb の THEME_COLORS / THEME_HUES と同じ名前）
    THEMES = { 'dark' => 'ダーク', 'sepia' => 'セピア', 'auto' => '端末に合わせる',
               'light' => 'ブルー（標準）', 'sky' => 'スカイ', 'teal' => 'ティール', 'mint' => 'ミント', 'green' => 'グリーン',
               'lime' => 'ライム', 'yellow' => 'イエロー', 'orange' => 'オレンジ', 'brown' => 'ブラウン',
               'red' => 'レッド', 'pink' => 'ピンク', 'magenta' => 'マゼンタ', 'purple' => 'パープル',
               'indigo' => 'インディゴ', 'navy' => 'ネイビー', 'slate' => 'スレート' }.freeze
    MODE_THEMES = %w[dark sepia auto].freeze   # 明暗のテーマ。これ以外は色のテーマ
    DEFAULT_THEME = 'light'

    module_function

    def normalize(email)
      email.to_s.strip.downcase
    end

    def path(email)
      File.join(DIR, Digest::SHA256.hexdigest(normalize(email))[0, 32] + '.json')
    end

    def clean(raw, max)
      raw.to_s.dup.force_encoding('UTF-8').scrub.gsub(/[[:cntrl:]&&[^\n]]+/, ' ').strip[0, max].to_s.strip
    end

    # メールのローカル部を既定の表示名にする
    def default_name(email)
      normalize(email).split('@').first.to_s
    end

    def find(email)
      data = Metisa::Storage.read_json(path(email))
      data.is_a?(Hash) ? data : nil
    end

    def default_profile(email)
      { 'email' => normalize(email), 'name' => default_name(email), 'title' => '', 'bio' => '',
        'created' => nil, 'last_login' => nil, 'updated' => nil }
    end

    # 登録済みならその内容、無ければ既定値（保存はしない）
    def get(email)
      find(email) || default_profile(email)
    end

    def display_name(email)
      e = normalize(email)
      return '' if e.empty?
      @names ||= {}
      @names[e] ||= begin
        n = get(e)['name'].to_s
        n.empty? ? default_name(e) : n
      end
    end

    def reset_cache
      @names = {}
    end

    # ログイン成功時に呼ぶ。初回は作成、以降は最終ログインだけ更新する。
    def touch_login(email)
      e = normalize(email)
      return nil if e.empty?
      Metisa::Storage.with_lock(LOCK) do
        profile = find(e) || default_profile(e).merge('created' => Time.now.to_i)
        profile['created'] ||= Time.now.to_i
        profile['last_login'] = Time.now.to_i
        Metisa::Storage.write_json(path(e), profile)
        profile
      end
    rescue SystemCallError, IOError => err
      warn "[metisa users] #{err.class}: #{err.message}"
      nil
    end

    # 本人のプロフィール更新。渡された項目だけ変える。戻り値は [profile, error]
    def update(email, attrs)
      e = normalize(email)
      return [nil, 'ユーザーが不正です'] unless Metisa::Auth.allowed?(e)
      Metisa::Storage.with_lock(LOCK) do
        profile = find(e) || default_profile(e).merge('created' => Time.now.to_i)
        if attrs.key?('name')
          n = clean(attrs['name'], NAME_MAX).delete("\n")
          return [nil, '表示名は必須です'] if n.empty?
          profile['name'] = n
        end
        profile['title'] = clean(attrs['title'], TITLE_MAX).delete("\n") if attrs.key?('title')
        profile['bio']   = clean(attrs['bio'], BIO_MAX) if attrs.key?('bio')
        if attrs.key?('theme')
          t = attrs['theme'].to_s
          return [nil, 'テーマが不正です'] unless THEMES.key?(t)
          profile['theme'] = t
        end
        profile['updated'] = Time.now.to_i
        Metisa::Storage.write_json(path(e), profile)
        reset_cache
        [profile, nil]
      end
    end

    def fmt_time(t)
      t.to_i.zero? ? '' : Time.at(t.to_i).strftime('%Y-%m-%d %H:%M')
    end

    # 画面・APIに出す形（メールは許可ユーザー内の公開情報として含める）
    def theme(email)
      t = get(email)['theme'].to_s
      THEMES.key?(t) ? t : DEFAULT_THEME
    end

    def public_view(email)
      p = get(email)
      { email: p['email'], name: display_name(email), title: p['title'].to_s, bio: p['bio'].to_s,
        theme: theme(email), last_login: fmt_time(p['last_login']) }
    end

    # 本文中の @名前 を許可ユーザーに解決する。名前は「表示名」か「メールの@より前」（空白を含まないもの）。
    def mentions(text)
      tokens = text.to_s.scan(/(?:\A|[[:space:]])@([^[:space:]@]{1,40})/).flatten.map(&:downcase).uniq
      return [] if tokens.empty?
      Array(Metisa::Config.load['allowed_emails']).map { |e| normalize(e) }.uniq.select do |e|
        tokens.include?(default_name(e).downcase) || tokens.include?(display_name(e).downcase)
      end
    end

    # 許可ユーザー全員（未ログインの人も既定値で含む）
    def all
      Array(Metisa::Config.load['allowed_emails']).map { |e| normalize(e) }.reject(&:empty?).uniq.map { |e| public_view(e) }
    end
  end
end
