# frozen_string_literal: true
require 'cgi'
require 'json'

module Metisa
  # 共通サービスの画面（/search/ /notifications/ /profile/）。サーバー側で描画する。
  module Pages
    APP_LABELS = { 'wiki' => 'Wiki', 'ticket' => 'Ticket', 'db' => 'DB', 'board' => 'Board', 'system' => 'システム' }.freeze

    module_function

    def h(value)
      CGI.escapeHTML(value.to_s)
    end

    def css
      <<~CSS
        <style>
          body{margin:0;background:var(--m-page,#f7f7f8);color:#25282d;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","Hiragino Sans","Noto Sans JP",sans-serif;line-height:1.6}
          .mp{max-width:860px;margin:0 auto;padding:36px 22px 80px}
          .mp h1{font-size:24px;letter-spacing:-.5px;margin:0 0 18px}
          .mp h2{font-size:15px;margin:30px 0 10px;color:#4a525b}
          .mp a{color:var(--m-ac-tx,#1f5fbf)}
          .mp-card{background:#fff;border:1px solid #e6e7e9;border-radius:10px;padding:14px 16px;margin:0 0 10px}
          .mp-card.unread{border-left:4px solid var(--m-ac,#1f5fbf)}
          .mp-row{display:flex;gap:10px;align-items:center;flex-wrap:wrap}
          .mp-title{font-weight:650;color:#17191c;text-decoration:none}
          .mp-meta{font-size:12px;color:#707780}
          .mp-snip{font-size:13px;color:#59616b;margin-top:4px;word-break:break-word}
          .mp-tag{display:inline-block;font-size:11px;font-weight:650;padding:1px 8px;border-radius:99px;background:#eeeeef;color:#4a525b}
          .mp input[type=search],.mp input[type=text],.mp textarea{box-sizing:border-box;width:100%;padding:9px 11px;border:1px solid #cfd3d8;border-radius:8px;font:inherit;background:#fff}
          .mp textarea{min-height:110px;resize:vertical}
          .mp select{padding:8px 10px;border:1px solid #cfd3d8;border-radius:8px;font:inherit;background:#fff}
          .mp button,.mp .mp-btn{padding:8px 14px;border:1px solid var(--m-brand,#25282d);border-radius:8px;background:var(--m-brand,#25282d);color:#fff;font:inherit;font-weight:600;cursor:pointer;text-decoration:none;display:inline-block}
          .mp button.ghost{background:#fff;color:#25282d;border-color:#cfd3d8}
          .mp label{display:block;font-size:12px;font-weight:650;color:#59616b;margin:14px 0 4px}
          .mp-filters{display:flex;gap:6px;flex-wrap:wrap;margin:12px 0 18px}
          .mp-filters a{padding:4px 12px;border-radius:99px;background:#fff;border:1px solid #e0e2e5;color:#4a525b;text-decoration:none;font-size:13px}
          .mp-filters a.on{background:var(--m-brand,#25282d);color:#fff;border-color:var(--m-brand,#25282d)}
          .mp-empty{color:#707780;padding:26px 0;text-align:center}
          .mp-msg{font-size:13px;margin-left:10px}
          mark{background:#fff1a8;padding:0 1px}
        </style>
      CSS
    end

    def shell(title, body, email)
      html = '<!doctype html><html lang="ja"><head><meta charset="utf-8">' \
             '<meta name="viewport" content="width=device-width,initial-scale=1"><title>' + h(title) + ' - Metisa</title>' +
             css + '</head><body><main class="mp">' + body + '</main></body></html>'
      Metisa::UI.inject(html, email, '')
    end

    def out(cgi, html, status = nil)
      opts = { 'type' => 'text/html; charset=utf-8', 'Cache-Control' => 'no-store' }
      opts['status'] = status if status
      cgi.out(opts) { html }
    end

    # 検索語を <mark> で強調（本文はエスケープ済みの文字列に対して行う）
    def highlight(text, words)
      out = h(text)
      words.each do |w|
        ew = h(w)
        next if ew.empty?
        out = out.gsub(/#{Regexp.escape(ew)}/i) { |m| "<mark>#{m}</mark>" }
      end
      out
    end

    # ---------- 検索 ----------

    def search(cgi, email)
      q = cgi['q'].to_s.strip[0, Metisa::Search::MAX_QUERY].to_s
      app = Metisa::Search::APPS.include?(cgi['app'].to_s) ? cgi['app'].to_s : ''
      body = +'<h1>検索</h1><form action="/search/" method="get" role="search">'
      body << '<input type="hidden" name="app" value="' + h(app) + '">' unless app.empty?
      body << '<input type="search" name="q" value="' + h(q) + '" placeholder="Wiki・Ticket・DB・Board をまとめて検索" autofocus></form>'
      if q.empty?
        body << '<p class="mp-empty">キーワードを入力してください（スペース区切りで AND 検索）。</p>'
      else
        res = Metisa::Search.run(q, apps: app.empty? ? [] : [app], limit: 100)
        words = Metisa::Search.terms(q)
        # 絞り込みの件数は、全アプリの結果から数える
        all = app.empty? ? res : Metisa::Search.run(q, limit: 1)
        qs = URI.encode_www_form('q' => q)
        body << '<nav class="mp-filters"><a href="/search/?' + qs + '"' + (app.empty? ? ' class="on"' : '') + '>すべて ' + all[:total].to_s + '</a>'
        Metisa::Search::APPS.each do |a|
          body << '<a href="/search/?' + qs + '&amp;app=' + a + '"' + (app == a ? ' class="on"' : '') + '>' + APP_LABELS[a] + ' ' + all[:counts][a].to_i.to_s + '</a>'
        end
        body << '</nav>'
        if res[:results].empty?
          body << '<p class="mp-empty">「' + h(q) + '」に一致するものは見つかりませんでした。</p>'
        else
          res[:results].each do |r|
            body << '<div class="mp-card"><div class="mp-row"><span class="mp-tag">' + h(APP_LABELS[r[:app]]) + '</span>' \
                    '<a class="mp-title" href="' + h(r[:url]) + '">' + highlight(r[:title], words) + '</a>' \
                    '<span class="mp-meta">' + h(r[:kind]) + '</span></div>'
            body << '<div class="mp-snip">' + highlight(r[:snippet], words) + '</div>' unless r[:snippet].empty?
            body << '</div>'
          end
          body << '<p class="mp-meta">' + res[:total].to_s + ' 件中 ' + res[:results].size.to_s + ' 件を表示</p>' if res[:total] > res[:results].size
        end
        body << '<p class="mp-meta">一部のアプリを検索できませんでした: ' + h(res[:errors].join(', ')) + '</p>' if res[:errors]
      end
      out(cgi, shell('検索', body, email))
    end

    # ---------- 通知 ----------

    def notifications(cgi, email)
      items = Metisa::Notifications.list(email, limit: 100)
      unread = items.count { |i| !i[:read] }
      body = +'<h1>通知</h1><div class="mp-row"><button id="readAll" class="ghost"' + (unread.zero? ? ' disabled' : '') + '>すべて既読にする</button>' \
              '<button id="clearRead" class="ghost">既読を削除</button><span id="msg" class="mp-msg mp-meta"></span></div><div style="height:14px"></div>'
      if items.empty?
        body << '<p class="mp-empty">通知はありません。</p>'
      else
        items.each do |i|
          body << '<div class="mp-card' + (i[:read] ? '' : ' unread') + '" data-id="' + h(i[:id]) + '"><div class="mp-row">' \
                  '<span class="mp-tag">' + h(APP_LABELS[i[:app]] || i[:app]) + '</span>' \
                  '<a class="mp-title notif-link" data-id="' + h(i[:id]) + '" href="' + h(i[:url]) + '">' + h(i[:title]) + '</a></div>'
          body << '<div class="mp-snip">' + h(i[:body]) + '</div>' unless i[:body].empty?
          who = i[:actor_name].to_s.empty? ? '' : h(i[:actor_name]) + ' ・ '
          body << '<div class="mp-meta">' + who + h(i[:at]) + '</div></div>'
        end
      end
      body << '<h2>ウォッチ中</h2>'
      watches = Metisa::Watches.list(email)
      if watches.empty?
        body << '<p class="mp-meta">ウォッチ中のページはありません。Wiki・Board・Ticket を開いたときにヘッダーの「ウォッチ」を押すと、更新やコメントの通知が届きます。</p>'
      else
        watches.each do |w|
          body << '<div class="mp-card"><div class="mp-row"><span class="mp-tag">' + h(APP_LABELS[w[:app]]) + '</span>' \
                  '<a class="mp-title" href="' + h(w[:url]) + '">' + h(w[:title]) + '</a>' \
                  '<button class="ghost unwatch" data-app="' + h(w[:app]) + '" data-id="' + h(w[:id]) + '">解除</button></div></div>'
        end
      end
      body << <<~JS
        <script>
        (function(){
          const msg = document.getElementById('msg');
          document.querySelectorAll('.unwatch').forEach(b => b.addEventListener('click', async () => {
            const j = await post('/api/watch', {app:b.dataset.app, id:b.dataset.id, on:'0'});
            if (j.ok) location.reload(); else msg.textContent = j.error || '失敗しました';
          }));
          async function post(path, data){
            const r = await fetch(path, {method:'POST', credentials:'same-origin', headers:{'Content-Type':'application/x-www-form-urlencoded'}, body:new URLSearchParams(data)});
            return r.json();
          }
          document.getElementById('readAll').addEventListener('click', async () => {
            const j = await post('/api/notifications/read', {all:'1'});
            if (j.ok) location.reload(); else msg.textContent = j.error || '失敗しました';
          });
          document.getElementById('clearRead').addEventListener('click', async () => {
            const j = await post('/api/notifications/clear', {});
            if (j.ok) location.reload(); else msg.textContent = j.error || '失敗しました';
          });
          // 通知を開いたら、その通知だけ既読にする
          document.querySelectorAll('.notif-link').forEach(a => a.addEventListener('click', () => {
            const body = new URLSearchParams({ids:a.dataset.id});
            if (navigator.sendBeacon) navigator.sendBeacon('/api/notifications/read', body);
          }));
        })();
        </script>
      JS
      out(cgi, shell('通知', body, email))
    end

    # ---------- プロフィール ----------

    def profile(cgi, email)
      me = Metisa::Users.public_view(email)
      body = +'<h1>プロフィール</h1><div class="mp-card"><div class="mp-meta">' + h(me[:email]) + '</div>' \
              '<label for="name">表示名</label><input type="text" id="name" maxlength="' + Metisa::Users::NAME_MAX.to_s + '" value="' + h(me[:name]) + '">' \
              '<label for="title">肩書き・担当</label><input type="text" id="title" maxlength="' + Metisa::Users::TITLE_MAX.to_s + '" value="' + h(me[:title]) + '">' \
              '<label for="theme">デザインテーマ（ヘッダー右端のユーザーアイコンからも切り替えられます）</label><select id="theme">' +
              Metisa::Users::THEMES.map { |k, v| '<option value="' + h(k) + '"' + (k == me[:theme] ? ' selected' : '') + '>' + h(v) + '</option>' }.join + '</select>' \
              '<label for="bio">自己紹介</label><textarea id="bio" maxlength="' + Metisa::Users::BIO_MAX.to_s + '">' + h(me[:bio]) + '</textarea>' \
              '<div class="mp-row" style="margin-top:14px"><button id="save">保存</button><span id="msg" class="mp-msg mp-meta"></span></div></div>'
      body << '<h2>メンバー</h2>'
      Metisa::Users.all.each do |u|
        body << '<div class="mp-card"><div class="mp-row"><span class="mp-title">' + h(u[:name]) + '</span>'
        body << '<span class="mp-tag">' + h(u[:title]) + '</span>' unless u[:title].empty?
        body << '<span class="mp-meta">' + h(u[:email]) + '</span></div>'
        body << '<div class="mp-snip">' + h(u[:bio]).gsub("\n", '<br>') + '</div>' unless u[:bio].empty?
        body << '</div>'
      end
      body << <<~JS
        <script>
        document.getElementById('theme').addEventListener('change', async e => {
          const msg = document.getElementById('msg');
          const ok = await window.MetisaTheme.set(e.target.value);
          msg.textContent = ok ? 'テーマを変更しました' : 'テーマを保存できませんでした';
        });
        document.getElementById('save').addEventListener('click', async () => {
          const msg = document.getElementById('msg');
          const data = new URLSearchParams({name:document.getElementById('name').value, title:document.getElementById('title').value, bio:document.getElementById('bio').value});
          try {
            const r = await fetch('/api/profile', {method:'POST', credentials:'same-origin', headers:{'Content-Type':'application/x-www-form-urlencoded'}, body:data});
            const j = await r.json();
            msg.textContent = j.ok ? '保存しました' : (j.error || '保存できませんでした');
            if (j.ok) setTimeout(() => location.reload(), 600);
          } catch (e) { msg.textContent = '通信に失敗しました'; }
        });
        </script>
      JS
      out(cgi, shell('プロフィール', body, email))
    end

    def dispatch(cgi, name)
      email = Metisa::Auth.current_email(cgi)
      return Metisa::Auth.login(cgi) unless email   # ログイン後、このページへ戻る
      case name
      when 'search' then search(cgi, email)
      when 'notifications' then notifications(cgi, email)
      when 'profile' then profile(cgi, email)
      end
    end
  end
end
