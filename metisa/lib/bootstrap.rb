# frozen_string_literal: true
require 'cgi'
require 'json'
require 'fileutils'
require_relative 'config'
require_relative 'storage'
require_relative 'auth'
require_relative 'users'
require_relative 'notifications'
require_relative 'ui'
require_relative 'sql'
require_relative 'http'
require_relative 'sanitize'
require_relative 'input'
require_relative 'revisions'
require_relative 'trash'
require_relative '../apps/wiki'
require_relative '../apps/ticket'
require_relative '../apps/db'
require_relative '../apps/board'
require_relative '../apps/feed'
require_relative 'watches'
require_relative 'search'
require_relative 'links'
require_relative 'recent'
require_relative 'api'
require_relative 'pages'

module Metisa
  ROOT = File.expand_path('..', File.dirname(__FILE__))
  APPS = {
    'wiki' => WikiApp,
    'ticket' => TicketApp,
    'db' => DbApp,
    'board' => BoardApp,
    'feed' => FeedApp
  }.freeze
  SERVICES = %w[search notifications profile].freeze   # 共通サービスの画面（/api/ は別扱い）

  module_function

  def route(cgi)
    path_info = ENV['PATH_INFO'].to_s
    segments = path_info.split('/').reject(&:empty?)
    app_name = segments.first.to_s
    # 共通サービス（アプリではないもの）
    return Api.dispatch(cgi, segments.drop(1)) if app_name == 'api'
    return Pages.dispatch(cgi, app_name) if SERVICES.include?(app_name)
    app = APPS[app_name]
    return Auth.error_page(cgi, 'ページが見つかりません', '指定されたページはありません。', '404 Not Found') unless app

    # パーマリンク（/wiki/<ページID>、/board/<ボードID>、/ticket/<プロジェクトキー>、/ticket/<チケットID>）は、
    # URLの2つ目の区切りをパラメータとして各アプリに渡す（?id= / ?p= で開くのと同じ扱い）
    seg = segments[1].to_s
    if %w[wiki ticket board].include?(app_name) && seg.match?(/\A[A-Za-z0-9_-]{1,50}\z/)
      key = app_name == 'ticket' && seg.match?(/\A[A-Za-z][A-Za-z0-9]{1,9}\z/) ? 'p' : 'id'
      cgi.params[key] = [seg] if cgi[key].to_s.empty?
    end

    # 各アプリの既存コードが生成するURLを、従来の /wiki/ 形式に保つ
    ENV['SCRIPT_NAME'] = "/#{app_name}/"
    data_dir = app.const_get(:DATA_DIR)
    FileUtils.mkdir_p(data_dir, mode: 0705)
    app.dispatch(cgi)
  end

  # トップの「最近の更新」（アプリ横断）。サーバー側で描画する
  def recent_html
    esc = ->(v) { CGI.escapeHTML(v.to_s) }
    names = { 'wiki' => 'Wiki', 'ticket' => 'Ticket', 'db' => 'DB', 'board' => 'Board' }
    rows = Recent.list
    out = +'<h2>最近の更新</h2>'
    return out + '<p class="metisa-recent-empty">まだ更新はありません。</p>' if rows.empty?
    today = Time.now.strftime('%Y-%m-%d')
    out << '<div class="metisa-rfilter"><button type="button" class="on" data-app="">すべて</button>'
    names.each_key { |k| out << '<button type="button" data-app="' + k + '">' + names[k] + '</button>' if rows.any? { |r| r[:app] == k } }
    out << '</div><ul class="metisa-recent">'
    rows.each do |r|
      t = Time.at(r[:t])
      shown = t.strftime('%Y-%m-%d') == today ? t.strftime('%H:%M') : t.strftime('%-m/%-d')
      out << '<li data-app="' + r[:app] + '"><a href="' + esc.call(r[:url]) + '"><span class="tag">' + names[r[:app]] + '</span>' \
             '<span class="ttl">' + esc.call(r[:title]) + '</span><span class="when" title="' + t.strftime('%Y-%m-%d %H:%M') + '">' + shown + '</span>'
      out << '<span class="sub">' + esc.call(r[:sub]) + '</span>' unless r[:sub].to_s.empty?
      out << '</a></li>'
    end
    out << '</ul><script>(function(){var bs=document.querySelectorAll(".metisa-rfilter button"),ls=document.querySelectorAll(".metisa-recent li");' \
           'bs.forEach(function(b){b.addEventListener("click",function(){bs.forEach(function(x){x.classList.toggle("on",x===b)});' \
           'ls.forEach(function(li){li.hidden=!!b.dataset.app&&li.dataset.app!==b.dataset.app})})})})();</script>'
  end

  def home(cgi)
    email = Auth.current_email(cgi)
    body = if email
      apps = [['wiki', 'Wiki'], ['ticket', 'Ticket'], ['db', 'DB'], ['board', 'Board'], ['feed', 'Feed']]
      links = apps.map { |key, title| '<a class="metisa-applink" href="/' + key + '/">' + title + '</a>' }.join
      '<main class="metisa-home"><h1>Metisa</h1><nav class="metisa-apps" aria-label="アプリ">' + links + '</nav>' + recent_html + '</main>'
    else
      '<main class="metisa-home metisa-login-home"><p class="metisa-eyebrow">OPEN COLLABORATION WORKSPACE</p><h1>Metisa</h1><p class="metisa-welcome">チームの情報と仕事を、ひとつの場所に。</p><a class="metisa-login-button" href="/index.cgi?action=login">Googleアカウントでログイン</a></main>'
    end
    style = <<~CSS
      <style>
        body{margin:0;background:#f7f7f8;color:#25282d;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}
        .metisa-home{max-width:860px;margin:0 auto;padding:36px 20px 80px}
        .metisa-home h1{font-size:28px;letter-spacing:-1px;margin:0 0 14px}
        .metisa-eyebrow{font-size:11px;font-weight:750;letter-spacing:1.8px;color:#858b93}
        .metisa-welcome{color:#68717b;margin:0 0 34px}
        .metisa-apps{display:flex;flex-wrap:wrap;gap:8px;margin:0 0 26px}
        .metisa-applink{padding:7px 18px;background:#fff;border:1px solid #d9dce0;border-radius:99px;color:inherit;text-decoration:none;font-weight:650;font-size:14px}
        .metisa-applink:hover{border-color:#8f959d}
        .metisa-home h2{font-size:15px;color:#4a525b;margin:0 0 8px}
        .metisa-rfilter{display:flex;flex-wrap:wrap;gap:6px;margin:0 0 10px}
        .metisa-rfilter button{font:inherit;font-size:12px;padding:3px 11px;border:1px solid #e0e2e5;border-radius:99px;background:#fff;color:#4a525b;cursor:pointer}
        .metisa-rfilter button.on{background:#25282d;color:#fff;border-color:#25282d}
        .metisa-recent{list-style:none;margin:0;padding:0;background:#fff;border:1px solid #e6e7e9;border-radius:10px}
        .metisa-recent li+li{border-top:1px solid #eeeff1}
        .metisa-recent a{display:grid;grid-template-columns:auto 1fr auto;gap:2px 10px;align-items:baseline;padding:10px 14px;color:inherit;text-decoration:none}
        .metisa-recent a:hover{background:#f6f7f8}
        .metisa-recent .tag{font-size:11px;font-weight:650;padding:1px 8px;border-radius:99px;background:#eeeeef;color:#4a525b}
        .metisa-recent .ttl{font-weight:600;min-width:0;overflow-wrap:anywhere}
        .metisa-recent .when{font-size:12px;color:#707780;white-space:nowrap}
        .metisa-recent .sub{grid-column:2;font-size:12px;color:#707780;min-width:0;overflow-wrap:anywhere}
        .metisa-recent-empty{color:#707780;padding:22px 0;text-align:center}
        .metisa-login-home{padding-top:15vh}.metisa-login-button{display:inline-block;margin-top:18px;padding:12px 18px;border-radius:8px;background:#25282d;color:#fff;text-decoration:none;font-weight:650}
        @media(max-width:600px){.metisa-home{padding:24px 14px 60px}.metisa-apps{flex-wrap:nowrap;gap:6px}.metisa-applink{flex:1 1 0;min-width:0;text-align:center;padding:9px 2px;font-size:13px}.metisa-recent a{grid-template-columns:auto 1fr;padding:10px 12px}.metisa-recent .when{grid-column:2;grid-row:2}.metisa-recent .sub{grid-row:3}}
      </style>
    CSS
    page = '<!doctype html><html lang="ja"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Metisa</title>' + style + '</head><body>' + body + '</body></html>'
    page = UI.inject(page, email, '')
    cgi.out('type' => 'text/html; charset=utf-8') { page }
  end

  def run(cgi)
    if (problem = Auth.config_problem)
      return Auth.error_page(cgi, 'Metisaの設定が必要です', problem, '500 Internal Server Error')
    end
    action = cgi['action'].to_s
    case action
    when 'login' then Auth.login(cgi)
    when 'callback' then Auth.callback(cgi)
    when 'logout' then Auth.logout(cgi)
    else
      if ENV['PATH_INFO'].to_s.empty?
        home(cgi)
      else
        route(cgi)
      end
    end
  end
end
