# frozen_string_literal: true
require 'cgi'
require 'json'

module Metisa
  module UI
    APP_LABELS = {
      'wiki' => 'Wiki',
      'ticket' => 'Ticket',
      'db' => 'DB',
      'board' => 'Board',
      'feed' => 'Feed'
    }.freeze

    # アプリごとの「共通ヘッダーに出す操作」。各アプリは自分でヘッダーを持たず、ここに宣言する。
    #   menu:   サイドバー（一覧）の表示／非表示ボタン（☰）。値はボタンの説明文。id は 'menu'
    #   new:    「＋ 作成」ボタン（ヘッダー中央）。{ id:, label:, title:, disabled:, menu: }。クリックの処理はアプリ側のJSが id で結びつける。
    #           menu: true のアプリは、クリックで作成の種類を選ぶメニューを MetisaUI.menu で開く（DB）
    #   status: 保存・通信の状態を出す欄（id は 'status'）
    #   home:   アプリ名のリンク（id は 'homeLink'）を、ページ再読み込みなしでトップに戻すためにアプリ側のJSが使う
    APP_TOOLS = {
      'wiki' => { menu: '文書一覧の表示／非表示', home: true,
                  new: { id: 'new', label: '＋ 作成', title: '新しいページを作る' } },
      'ticket' => { menu: 'チケット一覧の表示／非表示', status: true,
                    new: { id: 'newIssue', label: '＋ 作成', title: '新しいチケットを作成', disabled: true } },
      'db' => { menu: 'スキーマ一覧の表示／非表示', home: true,
                new: { id: 'newDb', label: '＋ 作成', title: 'スキーマ・テーブル・オブジェクトを作成', menu: true } },
      'board' => { menu: 'ボード一覧の表示／非表示',
                   new: { id: 'new', label: '＋ 作成', title: '新しいボードを作る' } },
      'feed' => { menu: '購読一覧の表示／非表示',
                  new: { id: 'newFeed', label: '＋ 購読', title: 'RSS／Atomフィードを登録' } }
    }.freeze

    # テーマ。ダークは「色を反転して色相を戻す」方式で、各アプリの色をそのまま使って全体を暗くする
    # （画像・動画・地図のタイルは、もう一度反転して元の色に戻す）。保存・印刷・書き出しの内容には影響しない。
    # 色のテーマ（標準の明るい配色のまま、アクセントの色だけを替える）。
    # 各アプリのCSSは var(--m-ac, 元の青) の形でこの変数を使っており、標準・ダーク・セピアでは変数が無いので元の青になる。
    #   ac=ボタン・選択中の色  dk=押したとき・濃い側  tx=文字に使う色  bg=薄い背景  bd=薄い枠線
    THEME_COLORS_BASE = {
      'orange' => { ac: '#d35f00', dk: '#b34f00', tx: '#a84a00', bg: '#ffe9d2', bd: '#ffd9b5', page: '#fdf1e4', surface: '#fff8f0', line: '#f1d6b8' },
      'navy'   => { ac: '#1f3b73', dk: '#172d59', tx: '#1f3b73', bg: '#dde5f4', bd: '#c3cfe6', page: '#e9edf6', surface: '#f4f6fb', line: '#cbd5e8' },
      'green'  => { ac: '#1e8e3e', dk: '#177a33', tx: '#137333', bg: '#dcf0e1', bd: '#bfe3c8', page: '#e8f3ea', surface: '#f4faf5', line: '#c5dfcb' },
      'red'    => { ac: '#d93025', dk: '#b3261e', tx: '#b3261e', bg: '#fbe0dd', bd: '#f6c3be', page: '#fcebe9', surface: '#fef6f5', line: '#efcdc9' }
    }.freeze

    # 色相(0-360)と彩度(0-100)から、ボタン・文字・薄い地色の8色を計算する（白い文字が読めるコントラストを確保する）
    THEME_HUES = {
      'sky' => [199, 85], 'teal' => [178, 80], 'mint' => [155, 65], 'lime' => [80, 75], 'yellow' => [45, 95],
      'brown' => [22, 45], 'pink' => [335, 75], 'magenta' => [305, 65], 'purple' => [270, 55], 'indigo' => [235, 55],
      'slate' => [215, 18]
    }.freeze

    def self.hsl_hex(h, s, l)
      s /= 100.0; l /= 100.0
      c = (1 - (2 * l - 1).abs) * s
      x = c * (1 - ((h / 60.0) % 2 - 1).abs)
      m = l - c / 2
      r, g, b = case (h % 360) / 60
                when 0 then [c, x, 0] when 1 then [x, c, 0] when 2 then [0, c, x]
                when 3 then [0, x, c] when 4 then [x, 0, c] else [c, 0, x]
                end
      '#' + [r, g, b].map { |v| format('%02x', ((v + m) * 255).round) }.join
    end

    def self.contrast_white(hex)
      lin = hex[1..6].scan(/../).map { |v| (c = v.hex / 255.0) <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055)**2.4 }
      1.05 / (0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2] + 0.05)
    end

    def self.derive_colors(h, s)
      l = 52
      l -= 1 while l > 20 && contrast_white(hsl_hex(h, s, l)) < 4.0
      lt = l
      lt -= 1 while lt > 15 && contrast_white(hsl_hex(h, s, lt)) < 5.5
      lo = [s, 60].min
      { ac: hsl_hex(h, s, l), dk: hsl_hex(h, s, [l - 8, 12].max), tx: hsl_hex(h, s, lt),
        bg: hsl_hex(h, [s, 75].min, 89), bd: hsl_hex(h, [s, 75].min, 82),
        page: hsl_hex(h, lo, 94.5), surface: hsl_hex(h, lo, 97.3), line: hsl_hex(h, [s, 40].min, 86) }
    end

    THEME_COLORS = THEME_COLORS_BASE.merge(Hash[THEME_HUES.map { |k, (h, s)| [k, derive_colors(h, s)] }]).freeze

    # メニューの見本の色
    THEME_SWATCH = { 'light' => '#2f6fed', 'dark' => '#1b1d21', 'sepia' => '#f4ecd8', 'auto' => 'linear-gradient(90deg,#fff 50%,#1b1d21 50%)' }
                   .merge(Hash[THEME_COLORS.map { |k, v| [k, v[:ac]] }]).freeze
    THEME_ICON = '<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M12 3v18" /><path d="M12 3a9 9 0 0 1 0 18z" fill="currentColor"/></svg>'

    APP_DESC = { 'wiki' => 'ドキュメント', 'ticket' => 'チケット管理', 'db' => 'データベース', 'board' => 'ホワイトボード', 'feed' => 'RSSリーダー' }.freeze
    SVG_OPEN = '<svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
    MENU_ICON = SVG_OPEN + '<path d="M4 6h16M4 12h16M4 18h16"/></svg>'
    GRID_ICON = SVG_OPEN + '<g fill="currentColor" stroke="none"><circle cx="5" cy="5" r="1.8"/><circle cx="12" cy="5" r="1.8"/><circle cx="19" cy="5" r="1.8"/><circle cx="5" cy="12" r="1.8"/><circle cx="12" cy="12" r="1.8"/><circle cx="19" cy="12" r="1.8"/><circle cx="5" cy="19" r="1.8"/><circle cx="12" cy="19" r="1.8"/><circle cx="19" cy="19" r="1.8"/></g></svg>'
    BELL_ICON = SVG_OPEN + '<path d="M6 8a6 6 0 0 1 12 0c0 7 3 9 3 9H3s3-2 3-9"/><path d="M10.3 21a1.94 1.94 0 0 0 3.4 0"/></svg>'

    module_function

    def current_app
      path = ENV['SCRIPT_NAME'].to_s
      name = path.split('/')[1].to_s
      APP_LABELS.key?(name) ? name : ''
    end

    # ロゴ画像（faviconと同じPNG）の置き場所。wiki 等と同じ config.json の icon_base（既定 /shared/icons/）
    def icon_base
      b = begin
        Metisa::Config.load['icon_base'].to_s.strip
      rescue StandardError
        ''   # 設定ファイルが読めないときのエラー画面でも、既定の場所でアイコンを出す
      end
      b = '/shared/icons/' if b.empty?
      b.end_with?('/') ? b : "#{b}/"
    end

    def initial(name)
      c = name.to_s.strip[0, 1].to_s
      c.empty? ? '?' : c.upcase
    end

    def esc(value)
      CGI.escapeHTML(value.to_s)
    end

    # 画面上部の共通ヘッダー（1段）。
    #   左: ☰（一覧の表示切替） / アプリ一覧ボタン / ロゴ / アプリ名
    #   中央: 検索窓 / ＋作成     右: 通知 / ユーザーアイコン（マイページを右側に開く）
    def header(email, active_app = current_app, tools = nil)
      tools ||= APP_TOOLS[active_app] || {}
      menu_btn = tools[:menu] ? %(<button type="button" id="menu" class="metisa-ibtn metisa-menu" title="#{esc(tools[:menu])}" aria-label="#{esc(tools[:menu])}">#{MENU_ICON}</button>) : ''
      apps = [%(<a role="menuitem" class="metisa-app" href="/" target="_blank" rel="noopener"><b class="metisa-app-chip">M</b><span><strong>Metisa ホーム</strong><small>アプリの一覧</small></span></a>)]
      APP_LABELS.each do |key, label|
        apps << %(<a role="menuitem" class="metisa-app#{key == active_app ? ' is-active' : ''}" href="/#{key}/" target="_blank" rel="noopener"><b class="metisa-app-chip">#{esc(label[0])}</b><span><strong>#{esc(label)}</strong><small>#{esc(APP_DESC[key])}</small></span></a>)
      end
      icon = esc(icon_base)
      logo = %(<a class="metisa-logo" href="/" title="Metisa" aria-label="Metisa ホーム"><img src="#{icon}favicon-48.png" srcset="#{icon}favicon-96.png 2x" width="28" height="28" alt="" onerror="this.replaceWith(Object.assign(document.createElement('span'),{className:'metisa-logo-m',textContent:'M'}))"></a>)
      app_name = APP_LABELS[active_app] || 'Metisa'
      app_href = APP_LABELS.key?(active_app) ? "/#{active_app}/" : '/'
      home_id = tools[:home] ? ' id="homeLink"' : ''
      status = tools[:status] ? '<span id="status" class="metisa-status" role="status" aria-live="polite"></span>' : ''
      nb = tools[:new]
      new_btn = ''
      if nb
        popup = nb[:menu] ? ' aria-haspopup="true" aria-expanded="false"' : ''
        new_btn = %(<button type="button" id="#{esc(nb[:id])}" class="metisa-new" title="#{esc(nb[:title])}"#{popup}#{nb[:disabled] ? ' disabled' : ''}>#{esc(nb[:label])}</button>)
      end
      me = Metisa::Users.public_view(email)
      unread = Metisa::Notifications.unread_count(email)
      badge = unread.positive? ? %(<span class="metisa-badge">#{unread > 99 ? '99+' : unread}</span>) : ''
      <<~HTML
        <header class="metisa-global-header">
          <div class="metisa-hl">
            #{menu_btn}<span class="metisa-pop-wrap"><button type="button" id="metisa-apps" class="metisa-ibtn" title="アプリ一覧" aria-label="アプリ一覧" aria-haspopup="true" aria-expanded="false">#{GRID_ICON}</button><div id="metisa-apps-menu" class="metisa-pop metisa-apps-pop" role="menu" aria-label="アプリ（別のタブで開きます）" hidden>#{apps.join}</div></span>
            #{logo}<a#{home_id} class="metisa-appname" href="#{app_href}" title="#{esc(app_name)}">#{esc(app_name)}</a>
          </div>
          <div class="metisa-hc">
            <form class="metisa-search" action="/search/" method="get" role="search"><input type="search" name="q" placeholder="検索" aria-label="Metisa内を横断検索" maxlength="100"></form>#{new_btn}
          </div>
          <div class="metisa-hr">
            #{status}<a class="metisa-ibtn metisa-bell" href="/notifications/" title="通知" aria-label="通知#{unread.positive? ? "（未読#{unread}件）" : ''}">#{BELL_ICON}#{badge}</a><button type="button" id="metisa-avatar" class="metisa-avatar" title="#{esc(me[:name])}" aria-label="マイページを開く" aria-haspopup="dialog" aria-expanded="false">#{esc(initial(me[:name]))}</button>
          </div>
        </header>
        #{drawer(me)}
        #{ui_script}
        #{watch_script}
      HTML
    end

    # 右側に開くマイページ（アカウント名・カラーテーマ・プロフィール更新・ログアウト）
    def drawer(me)
      modes = Metisa::Users::THEMES.select { |k, _| Metisa::Users::MODE_THEMES.include?(k) }.map do |key, label|
        %(<button type="button" class="mu-mode" data-theme="#{key}" data-label="#{esc(label)}" aria-checked="false" role="radio"><i style="background:#{THEME_SWATCH[key]}"></i>#{esc(label)}</button>)
      end
      colors = Metisa::Users::THEMES.reject { |k, _| Metisa::Users::MODE_THEMES.include?(k) }.map do |key, label|
        %(<button type="button" class="mu-sw" data-theme="#{key}" data-label="#{esc(label)}" aria-checked="false" role="radio" title="#{esc(label)}" aria-label="#{esc(label)}" style="background:#{THEME_SWATCH[key]}"></button>)
      end
      <<~HTML
        <div id="metisa-backdrop" class="metisa-backdrop"></div>
        <aside id="metisa-drawer" class="metisa-drawer" role="dialog" aria-label="マイページ" aria-hidden="true">
          <div class="mu-head">
            <span class="metisa-avatar is-big" id="mu-avatar" aria-hidden="true">#{esc(initial(me[:name]))}</span>
            <div class="mu-who"><strong id="mu-name">#{esc(me[:name])}</strong><div class="mu-sub" id="mu-title">#{esc(me[:title])}</div><div class="mu-sub">#{esc(me[:email])}</div></div>
            <button type="button" id="mu-close" class="metisa-ibtn" aria-label="閉じる" title="閉じる">✕</button>
          </div>
          <section class="mu-sec">
            <h3>カラーテーマ <span id="mu-theme-label" class="mu-cur"></span></h3>
            <div class="mu-modes" role="radiogroup" aria-label="明るさ">#{modes.join}</div>
            <div class="mu-grid" role="radiogroup" aria-label="カラー">#{colors.join}</div>
          </section>
          <section class="mu-sec">
            <h3>プロフィール</h3>
            <label for="mu-in-name">表示名</label><input type="text" id="mu-in-name" maxlength="#{Metisa::Users::NAME_MAX}" value="#{esc(me[:name])}">
            <label for="mu-in-title">肩書き・担当</label><input type="text" id="mu-in-title" maxlength="#{Metisa::Users::TITLE_MAX}" value="#{esc(me[:title])}">
            <label for="mu-in-bio">自己紹介</label><textarea id="mu-in-bio" rows="3" maxlength="#{Metisa::Users::BIO_MAX}">#{esc(me[:bio])}</textarea>
            <div class="mu-row"><button type="button" id="mu-save" class="mu-primary">更新</button><span id="mu-msg" class="mu-msg" role="status" aria-live="polite"></span></div>
          </section>
          <section class="mu-sec mu-links"><a href="/notifications/">通知の一覧</a><a href="/profile/">メンバー・ウォッチの一覧</a></section>
          <div class="mu-foot"><a class="mu-logout" href="/index.cgi?action=logout">ログアウト</a></div>
        </aside>
      HTML
    end

    # ヘッダーの動き: ポップアップ、アプリ一覧、マイページ（右サイドメニュー）、テーマ、プロフィール更新。
    # window.MetisaTheme.set(名前) と window.MetisaUI.menu(ボタン, 項目) は、各アプリ・各ページからも使える。
    def ui_script
      <<~'HTML'
        <script>
        (function(){
          var doc = document, root = doc.documentElement;
          function $(id){ return doc.getElementById(id); }
          var openPop = null;
          function closePop(){
            if (!openPop) return;
            openPop.el.hidden = true;
            if (openPop.btn) openPop.btn.setAttribute('aria-expanded', 'false');
            if (openPop.el.getAttribute('data-dyn')) openPop.el.parentNode && openPop.el.parentNode.removeChild(openPop.el);
            openPop = null;
          }
          function showPop(el, btn){ closePop(); el.hidden = false; if (btn) btn.setAttribute('aria-expanded', 'true'); openPop = { el: el, btn: btn }; }
          doc.addEventListener('click', function(e){
            if (openPop && !openPop.el.contains(e.target) && !(openPop.btn && openPop.btn.contains(e.target))) closePop();
          });
          // アプリ一覧（各アプリは別のタブで開く）
          var appsBtn = $('metisa-apps'), appsMenu = $('metisa-apps-menu');
          appsBtn.addEventListener('click', function(e){ e.stopPropagation(); if (openPop && openPop.el === appsMenu) closePop(); else showPop(appsMenu, appsBtn); });
          appsMenu.addEventListener('click', function(){ closePop(); });
          // 項目を選ぶ小さなメニュー（DBの「＋作成」などで使う）
          function menu(anchor, items){
            closePop();
            var el = doc.createElement('div');
            el.className = 'metisa-pop metisa-pop-fixed'; el.setAttribute('role', 'menu'); el.setAttribute('data-dyn', '1');
            items.filter(Boolean).forEach(function(it){
              var b = doc.createElement('button'); b.type = 'button'; b.className = 'metisa-pop-item'; b.setAttribute('role', 'menuitem');
              b.textContent = it.label; b.disabled = !!it.disabled;
              b.addEventListener('click', function(){ closePop(); if (it.run) it.run(); });
              el.appendChild(b);
            });
            var r = anchor.getBoundingClientRect();
            el.style.top = (r.bottom + 6) + 'px';
            el.style.left = Math.max(8, Math.min(r.left, (window.innerWidth || 800) - 250)) + 'px';
            doc.body.appendChild(el);
            showPop(el, anchor);
            var first = el.querySelector('button:not(:disabled)'); if (first) first.focus();
          }
          // ---- 全アプリ共通の小さな道具 ----
          // サーバーの応答をJSONとして読む。JSONでなければ、HTTPの状態と本文の一部を添えたエラーにする
          async function readJson(r){
            var text = await r.text();
            try { return JSON.parse(text); } catch (_) {
              var snippet = text.replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 120);
              throw new Error('サーバーの応答が不正です（HTTP ' + r.status + '）' + (snippet ? '：' + snippet : '（本文なし）'));
            }
          }
          // 画面の下に、数秒だけ出るメッセージ。err を true にすると赤く、長めに出る
          var toastEl = null, toastTimer = 0;
          function toast(text, err){
            if (!toastEl) {
              toastEl = doc.createElement('div'); toastEl.id = 'metisa-toast'; toastEl.className = 'metisa-toast';
              toastEl.setAttribute('role', 'status'); toastEl.setAttribute('aria-live', 'polite'); doc.body.appendChild(toastEl);
            }
            toastEl.textContent = text;
            toastEl.className = 'metisa-toast show' + (err ? ' err' : '');
            clearTimeout(toastTimer);
            toastTimer = setTimeout(function(){ toastEl.className = 'metisa-toast'; }, err ? 6000 : 2800);
          }
          // アドレスバーを url に合わせる（how: 'push' | 'replace'）。同じURL・別のオリジンのときは何もしない
          function navigate(url, how, state){
            try {
              var target = new URL(url, location.href);
              if (target.origin !== location.origin || target.href === location.href) return;
              history[how === 'replace' ? 'replaceState' : 'pushState'](state || null, '', target.href);
            } catch (e) { /* アドレスバーを変えられなくても、動作に影響しない */ }
          }
          // 「最近の更新」の一覧（日ごとにまとめて、新しい順）。
          //   host: 入れる要素 / rows: [{ key, time('YYYY-MM-DD HH:MM'…または Date), title, sub, badge(要素), onOpen? }]
          //   opts: { onOpen(row), empty: '該当なしのメッセージ', limit: 300 }
          function pad2(n){ return String(n).padStart(2, '0'); }
          function ymd(d){ return d.getFullYear() + '-' + pad2(d.getMonth() + 1) + '-' + pad2(d.getDate()); }
          function parseTime(u){
            if (u instanceof Date) return u;
            var m = /^(\d{4})-(\d\d)-(\d\d)[ T](\d\d):(\d\d)/.exec(u || '');
            return m ? new Date(+m[1], +m[2] - 1, +m[3], +m[4], +m[5]) : null;
          }
          function dayLabel(d){
            var t = new Date(), y = new Date(t.getFullYear(), t.getMonth(), t.getDate() - 1);
            var base = d.getFullYear() + '年' + (d.getMonth() + 1) + '月' + d.getDate() + '日（' + '日月火水木金土'[d.getDay()] + '）';
            return ymd(d) === ymd(t) ? '今日　' + base : ymd(d) === ymd(y) ? '昨日　' + base : base;
          }
          function recentList(host, rows, opts){
            opts = opts || {};
            host.replaceChildren();
            host.classList.add('metisa-rv');
            var items = rows.map(function(r){ return { r: r, t: parseTime(r.time) }; }).filter(function(x){ return x.t; })
              .sort(function(a, b){ return b.t - a.t; });
            if (!items.length) {
              var e = doc.createElement('div'); e.className = 'metisa-rv-empty'; e.textContent = opts.empty || '該当するものはありません'; host.appendChild(e);
              return 0;
            }
            var last = '';
            items.slice(0, opts.limit || 300).forEach(function(x){
              var key = ymd(x.t);
              if (key !== last) { last = key; var h = doc.createElement('div'); h.className = 'metisa-rv-day'; h.textContent = dayLabel(x.t); host.appendChild(h); }
              var row = doc.createElement('div'); row.className = 'metisa-rv-row'; row.tabIndex = 0; row.setAttribute('role', 'link');
              var tm = doc.createElement('span'); tm.className = 'metisa-rv-time'; tm.textContent = pad2(x.t.getHours()) + ':' + pad2(x.t.getMinutes());
              var mn = doc.createElement('span'); mn.className = 'metisa-rv-main';
              var ti = doc.createElement('span'); ti.className = 'metisa-rv-title'; ti.textContent = x.r.title; mn.appendChild(ti);
              if (x.r.sub) { var sb = doc.createElement('span'); sb.className = 'metisa-rv-sub'; sb.textContent = x.r.sub; mn.appendChild(sb); }
              row.appendChild(tm); row.appendChild(mn);
              if (x.r.badge) row.appendChild(x.r.badge);
              var open = function(){ if (x.r.onOpen) x.r.onOpen(x.r); else if (opts.onOpen) opts.onOpen(x.r); };
              row.addEventListener('click', open);
              row.addEventListener('keydown', function(ev){ if (ev.key === 'Enter') open(); });
              host.appendChild(row);
            });
            return items.length;
          }
          // サイドバー上部の道具：絞り込み欄（✕で解除）と、「⋯」メニュー（並び順・アプリ独自の項目）。
          //   o.input   既存の絞り込み欄（<input>）。イベント（input）はそのまま使える
          //   o.sort    { key:'保存キー', def:'初期の並び順', modes:[[値,'ラベル','ツールチップ'],…] }  省略すると並び順なし
          //   o.items   メニューの項目。{ id, label, title, run } / 'sep' / { section:'見出し' } / 'sort'（並び順の項目をここに置く）
          //   o.onSort(mode)  並び順が変わったとき。o.menuTitle  ⋯ボタンの説明
          //   戻り値 { getSort, setSort, refreshClear, button, menu }
          var canHover = window.matchMedia ? window.matchMedia('(hover: hover) and (pointer: fine)') : { matches: false };
          function sideTools(o){
            var input = o.input, mode = o.sort ? o.sort.def : '';
            if (o.sort) { try { var saved = localStorage.getItem(o.sort.key); if (saved && o.sort.modes.some(function(m){ return m[0] === saved; })) mode = saved; } catch (e) {} }
            var row = doc.createElement('div'); row.className = 'metisa-st-row';
            var fw = doc.createElement('span'); fw.className = 'metisa-st-filter';
            input.parentNode.insertBefore(row, input); row.appendChild(fw); fw.appendChild(input);
            var clear = doc.createElement('button'); clear.type = 'button'; clear.className = 'metisa-st-clear';
            clear.title = '絞り込みを解除'; clear.setAttribute('aria-label', '絞り込みを解除'); clear.textContent = '✕'; clear.hidden = true;
            fw.appendChild(clear);
            function refreshClear(){ clear.hidden = !input.value; }
            // 入力しただけでは絞り込まない。Enter／🔍／✕ のときに、アプリ側の input リスナーを動かす
            var go = doc.createElement('button'); go.type = 'button'; go.className = 'metisa-st-go';
            go.title = '絞り込む（Enter）'; go.setAttribute('aria-label', '絞り込む'); go.textContent = '🔍';
            fw.insertBefore(go, clear);
            var applied = input.value, committing = false;
            function commit(){
              applied = input.value; go.classList.remove('on'); refreshClear();
              committing = true;
              try { input.dispatchEvent(new Event('input', { bubbles: true })); } finally { committing = false; }
            }
            input.addEventListener('input', function(e){
              if (committing) return;
              e.stopImmediatePropagation();
              refreshClear();
              if (!input.value) { commit(); return; }
              go.classList.toggle('on', input.value !== applied);
            }, true);
            input.addEventListener('keydown', function(e){
              if (e.key === 'Enter' && !e.isComposing && e.keyCode !== 229) { e.preventDefault(); commit(); }
            });
            go.addEventListener('click', commit);
            clear.addEventListener('click', function(){ input.value = ''; commit(); input.focus(); });
            refreshClear();

            var wrap = doc.createElement('div'); wrap.className = 'metisa-st-menuwrap';
            var btn = doc.createElement('button'); btn.type = 'button'; btn.className = 'metisa-st-btn'; btn.textContent = '⋯';
            btn.title = o.menuTitle || 'メニュー'; btn.setAttribute('aria-label', 'メニュー'); btn.setAttribute('aria-haspopup', 'menu'); btn.setAttribute('aria-expanded', 'false');
            var menuEl = doc.createElement('div'); menuEl.className = 'metisa-st-menu'; menuEl.setAttribute('role', 'menu'); menuEl.hidden = true;
            wrap.appendChild(btn); wrap.appendChild(menuEl); row.appendChild(wrap);

            var sortBtns = [];
            function item(it){
              var b = doc.createElement('button'); b.type = 'button'; b.className = 'metisa-st-item'; b.setAttribute('role', 'menuitem');
              if (it.id) b.id = it.id; if (it.title) b.title = it.title; b.textContent = it.label;
              b.addEventListener('click', function(){ if (it.run) it.run(); });
              return b;
            }
            function sortItems(){
              var label = doc.createElement('div'); label.className = 'metisa-st-label'; label.textContent = '並び順'; menuEl.appendChild(label);
              o.sort.modes.forEach(function(m){
                var b = doc.createElement('button'); b.type = 'button'; b.className = 'metisa-st-item metisa-st-sort'; b.setAttribute('role', 'menuitemradio');
                b.dataset.sort = m[0]; b.textContent = m[1]; if (m[2]) b.title = m[2];
                b.addEventListener('click', function(){ setSort(m[0], true); });
                menuEl.appendChild(b); sortBtns.push(b);
              });
            }
            var items = o.items || [];
            if (o.sort && items.indexOf('sort') < 0) items = items.concat(items.length ? ['sep'] : [], ['sort']);
            items.forEach(function(it){
              if (it === 'sep') { var d = doc.createElement('div'); d.className = 'metisa-st-sep'; menuEl.appendChild(d); }
              else if (it === 'sort') sortItems();
              else if (it.section) { var l = doc.createElement('div'); l.className = 'metisa-st-label'; l.textContent = it.section; menuEl.appendChild(l); }
              else menuEl.appendChild(item(it));
            });
            function syncSort(){ sortBtns.forEach(function(b){ var on = b.dataset.sort === mode; b.classList.toggle('on', on); b.setAttribute('aria-checked', on ? 'true' : 'false'); }); }
            function setSort(m, user){
              mode = m;
              if (user) { try { localStorage.setItem(o.sort.key, m); } catch (e) {} }
              syncSort();
              if (user && o.onSort) { o.onSort(m); var lab = o.sort.modes.filter(function(x){ return x[0] === m; })[0]; if (lab) toast(lab[1] + 'に並べました'); }
            }
            syncSort();

            var timer = 0, pinned = false;
            function toggle(open){
              clearTimeout(timer); menuEl.hidden = !open; if (!open) pinned = false;
              btn.setAttribute('aria-expanded', open ? 'true' : 'false');
            }
            btn.addEventListener('click', function(e){
              e.stopPropagation();
              if (menuEl.hidden) { toggle(true); pinned = true; } else if (!pinned) pinned = true; else toggle(false);
            });
            wrap.addEventListener('mouseenter', function(){ if (canHover.matches) { clearTimeout(timer); if (menuEl.hidden) toggle(true); } });
            wrap.addEventListener('mouseleave', function(){ if (canHover.matches && !pinned) timer = setTimeout(function(){ toggle(false); }, 250); });
            menuEl.addEventListener('click', function(e){ if (e.target.closest('button')) toggle(false); });
            doc.addEventListener('click', function(e){ if (!menuEl.hidden && !wrap.contains(e.target)) toggle(false); });
            doc.addEventListener('keydown', function(e){ if (e.key === 'Escape' && !menuEl.hidden) { toggle(false); btn.focus(); } });
            return { getSort: function(){ return mode; }, setSort: function(m){ setSort(m, false); }, refreshClear: function(){ applied = input.value; go.classList.remove('on'); refreshClear(); }, button: btn, menu: menuEl };
          }
          // 未保存の変更の扱い
          //   discardOk(dirty, '破棄して開きますか？')  変更があるときだけ確認する。続けてよければ true
          //   guardUnload(() => dirty)                  ページを閉じる・更新するときに、変更があれば警告する
          function discardOk(dirty, tail){
            return !dirty || confirm('未保存の変更があります。' + (tail || '破棄しますか？'));
          }
          function guardUnload(isDirty){
            window.addEventListener('beforeunload', function(e){ if (isDirty()) { e.preventDefault(); e.returnValue = ''; } });
          }
          // ツールバーなどの状態表示（<span id="status">）に出すメッセージ。返す関数 msg(text, err) を、各アプリが使う。
          //   表示は 'show' クラス（エラーは 'err'）。エラーは長めに表示。o.onShow: 表示した直後に呼ぶ / o.clearText: 消すとき文字も空にする
          function statusMsg(el, o){
            o = o || {};
            var timer = 0;
            return function(text, err){
              el.textContent = text;
              el.className = (err ? 'err ' : '') + 'show';
              if (o.onShow) o.onShow();
              clearTimeout(timer);
              timer = setTimeout(function(){
                el.classList.remove('show');
                if (o.clearText) { el.textContent = ''; el.className = ''; }
              }, err ? 9000 : 4500);
            };
          }
          // 被リンクの一覧ダイアログ。o = { url: 'API?action=backlinks&id=…', title: '見出し' }
          function backlinks(o){
            var ov = doc.createElement('div'); ov.className = 'metisa-bl';
            var box = doc.createElement('div'); box.className = 'metisa-bl-box'; box.setAttribute('role', 'dialog');
            var head = doc.createElement('div'); head.className = 'metisa-bl-head';
            var t = doc.createElement('span'); t.className = 't'; t.textContent = o.title || '被リンク';
            var x = doc.createElement('button'); x.type = 'button'; x.className = 'metisa-bl-x'; x.textContent = '閉じる';
            head.appendChild(t); head.appendChild(x);
            var list = doc.createElement('div'); list.className = 'metisa-bl-list'; list.textContent = '読み込み中…';
            box.appendChild(head); box.appendChild(list); ov.appendChild(box); doc.body.appendChild(ov);
            function close(){ doc.removeEventListener('keydown', onKey, true); if (ov.parentNode) ov.parentNode.removeChild(ov); }
            function onKey(e){ if (e.key === 'Escape') { e.stopPropagation(); close(); } }
            doc.addEventListener('keydown', onKey, true);
            x.onclick = close;
            ov.addEventListener('mousedown', function(e){ if (e.target === ov) close(); });
            x.focus();
            fetch(o.url, { credentials: 'same-origin', cache: 'no-store' }).then(readJson).then(function(j){
              if (!j || j.ok === false) throw new Error((j && j.error) || '取得できませんでした');
              var links = j.links || [];
              t.textContent = (o.title || '被リンク') + '（' + links.length + '件）';
              list.textContent = '';
              if (!links.length) { var em = doc.createElement('div'); em.className = 'metisa-bl-empty'; em.textContent = 'このページを参照しているものは、まだありません'; list.appendChild(em); return; }
              links.forEach(function(l){
                var a = doc.createElement('a'); a.className = 'metisa-bl-row'; a.href = l.url;
                var kind = doc.createElement('span'); kind.className = 'k ' + l.app; kind.textContent = l.app === 'ticket' ? 'チケット' : l.app === 'board' ? 'ボード' : 'ページ';
                var nm = doc.createElement('span'); nm.className = 'n'; nm.textContent = l.title;
                var meta = doc.createElement('span'); meta.className = 'm';
                meta.textContent = [l.where, l.updated].filter(Boolean).join(' ・ ');
                a.appendChild(kind); a.appendChild(nm); a.appendChild(meta); list.appendChild(a);
              });
            }).catch(function(e){ list.textContent = '被リンクを取得できませんでした：' + e.message; });
          }
          window.MetisaUI = { backlinks: backlinks, menu: menu, statusMsg: statusMsg, discardOk: discardOk, guardUnload: guardUnload, readJson: readJson, toast: toast, navigate: navigate, recentList: recentList, parseTime: parseTime, sideTools: sideTools };

          // マイページ（右サイドメニュー）
          var drawer = $('metisa-drawer'), back = $('metisa-backdrop'), avatar = $('metisa-avatar');
          function openDrawer(){
            closePop(); mark();
            drawer.classList.add('is-open'); back.classList.add('is-open');
            drawer.setAttribute('aria-hidden', 'false'); avatar.setAttribute('aria-expanded', 'true');
            $('mu-close').focus();
          }
          function closeDrawer(focus){
            drawer.classList.remove('is-open'); back.classList.remove('is-open');
            drawer.setAttribute('aria-hidden', 'true'); avatar.setAttribute('aria-expanded', 'false');
            if (focus) avatar.focus();
          }
          avatar.addEventListener('click', function(e){ e.stopPropagation(); if (drawer.classList.contains('is-open')) closeDrawer(false); else openDrawer(); });
          back.addEventListener('click', function(){ closeDrawer(false); });
          $('mu-close').addEventListener('click', function(){ closeDrawer(true); });
          doc.addEventListener('keydown', function(e){
            if (e.key !== 'Escape') return;
            if (openPop) { var b = openPop.btn; closePop(); if (b) b.focus(); return; }
            if (drawer.classList.contains('is-open')) { e.preventDefault(); closeDrawer(true); }
          });

          // カラーテーマ
          var LABELS = {};
          Array.prototype.forEach.call(drawer.querySelectorAll('[data-theme]'), function(b){ LABELS[b.getAttribute('data-theme')] = b.getAttribute('data-label'); });
          function current(){ var t = root.getAttribute('data-theme'); return LABELS[t] ? t : 'light'; }
          function mark(){
            var cur = current();
            Array.prototype.forEach.call(drawer.querySelectorAll('[data-theme]'), function(b){
              var on = b.getAttribute('data-theme') === cur;
              b.classList.toggle('is-on', on); b.setAttribute('aria-checked', on ? 'true' : 'false');
            });
            $('mu-theme-label').textContent = '：' + LABELS[cur];
          }
          function set(t){
            if (!LABELS[t]) return Promise.resolve(false);
            root.setAttribute('data-theme', t); mark();
            return fetch('/api/profile', { method: 'POST', credentials: 'same-origin', body: new URLSearchParams({ theme: t }) })
              .then(function(r){ return r.json(); }).then(function(j){ return !!j.ok; }).catch(function(){ return false; });
          }
          window.MetisaTheme = { set: set, current: current, labels: LABELS };
          drawer.addEventListener('click', function(e){
            var b = e.target.closest ? e.target.closest('[data-theme]') : null;
            if (!b) return;
            set(b.getAttribute('data-theme')).then(function(ok){ if (!ok) { var m = $('mu-msg'); m.textContent = 'テーマを保存できませんでした'; } });
          });
          mark();

          // プロフィールの更新
          $('mu-save').addEventListener('click', function(){
            var msg = $('mu-msg'); msg.textContent = '更新中…';
            fetch('/api/profile', { method: 'POST', credentials: 'same-origin',
              body: new URLSearchParams({ name: $('mu-in-name').value, title: $('mu-in-title').value, bio: $('mu-in-bio').value }) })
              .then(function(r){ return r.json(); })
              .then(function(j){
                if (!j.ok) { msg.textContent = j.error || '更新できませんでした'; return; }
                var n = j.me.name, ch = (Array.from(n)[0] || '?').toUpperCase();
                $('mu-name').textContent = n; $('mu-title').textContent = j.me.title;
                $('mu-avatar').textContent = ch; avatar.textContent = ch; avatar.title = n;
                msg.textContent = '更新しました';
              })
              .catch(function(){ msg.textContent = '更新できませんでした'; });
          });
        })();
        </script>
      HTML
    end

    # 開いているページ（Wiki・Board・Ticket）をウォッチするボタン。
    # ボタンは各アプリの上部メニューにある <span id="metisa-watch-slot"> の中に置く（スロットが無いアプリでは出さない）。
    # 画面遷移（pushState）にも追従するため、URLを定期的に見て対象が変わったら状態を取り直す。
    def watch_script
      <<~'HTML'
        <script>
        (function(){
          if (!window.fetch) return;
          var btn = document.createElement('button');
          btn.type = 'button'; btn.id = 'metisa-watch'; btn.hidden = true;
          var cur = '', state = null;
          function target(){
            var p = location.pathname, m = p.match(/^\/(wiki|board|ticket)\/([A-Za-z0-9_-]{1,50})\/?$/);
            var app = m ? m[1] : ((p.match(/^\/(wiki|board|ticket)\//) || [])[1] || ''), id = m ? m[2] : (new URLSearchParams(location.search).get('id') || '');
            if (!app || !id) return null;
            if (app === 'ticket' && !/^[A-Z][A-Z0-9]{1,9}-\d+$/.test(id)) return null;
            return { app: app, id: id };
          }
          function draw(){
            var slot = document.getElementById('metisa-watch-slot');
            if (slot && btn.parentNode !== slot) slot.appendChild(btn);
            if (!state || !slot) { btn.hidden = true; return; }
            btn.hidden = false;
            btn.className = 'metisa-watch' + (state.watching ? ' is-on' : '');
            btn.textContent = state.watching ? 'ウォッチ中' : 'ウォッチ';
            btn.title = state.watching ? '更新やコメントの通知が届きます（クリックで解除）' : 'クリックすると、更新やコメントの通知が届きます';
          }
          function load(t){
            fetch('/api/watch?app=' + t.app + '&id=' + encodeURIComponent(t.id), { credentials: 'same-origin' })
              .then(function(r){ return r.json(); })
              .then(function(j){ var n = target(); if (n && n.app === t.app && n.id === t.id) { state = j.ok ? j : null; draw(); } })
              .catch(function(){ state = null; draw(); });
          }
          function check(){
            var t = target(), key = t ? t.app + ':' + t.id : '';
            if (key !== cur) { cur = key; state = null; if (t) load(t); }
            draw();
          }
          btn.addEventListener('click', function(){
            var t = target(); if (!t || !state) return;
            var body = new URLSearchParams({ app: t.app, id: t.id, on: state.watching ? '0' : '1' });
            fetch('/api/watch', { method: 'POST', credentials: 'same-origin', body: body })
              .then(function(r){ return r.json(); })
              .then(function(j){ if (j.ok) { state = j; draw(); } });
          });
          check(); setInterval(check, 700);
        })();
        </script>
      HTML
    end

    def theme_css
      dark = 'filter:invert(1) hue-rotate(180deg) brightness(.93)'
      <<~CSS
        html[data-theme=dark]{background:#fff;#{dark}}
        html[data-theme=dark] img,html[data-theme=dark] video,html[data-theme=dark] canvas,html[data-theme=dark] iframe{filter:invert(1) hue-rotate(180deg) brightness(1.075)}
        @media(prefers-color-scheme:dark){
          html[data-theme=auto]{background:#fff;#{dark}}
          html[data-theme=auto] img,html[data-theme=auto] video,html[data-theme=auto] canvas,html[data-theme=auto] iframe{filter:invert(1) hue-rotate(180deg) brightness(1.075)}
        }
        #{THEME_COLORS.map { |k, c| "html[data-theme=#{k}]{--m-ac:#{c[:ac]};--m-ac-dk:#{c[:dk]};--m-ac-tx:#{c[:tx]};--m-ac-bg:#{c[:bg]};--m-ac-bd:#{c[:bd]};--m-brand:#{c[:ac]};--m-nav-bg:#{c[:bg]};--m-nav-tx:#{c[:tx]};--m-page:#{c[:page]};--m-surface:#{c[:surface]};--m-line:#{c[:line]}}" }.join("\n        ")}
        html[data-theme=sepia]{background:#f4ecd8;filter:sepia(.32) saturate(1.05) brightness(.97)}
        @media print{html[data-theme]{filter:none !important;background:#fff !important}html[data-theme] img,html[data-theme] video,html[data-theme] canvas,html[data-theme] iframe{filter:none !important}.metisa-global-header,.metisa-drawer,.metisa-backdrop{display:none !important}}
      CSS
    end

    def stylesheet
      <<~HTML
        <style id="metisa-global-ui">
          #{theme_css}
          :root{--metisa-ink:#25282d;--metisa-muted:#707780;--metisa-line:#e5e7eb}
          .metisa-global-header,.metisa-drawer,.metisa-pop{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","Hiragino Sans","Noto Sans JP",sans-serif}
          .metisa-global-header{box-sizing:border-box;position:sticky;top:0;z-index:10000;display:flex;align-items:center;gap:16px;min-height:54px;padding:0 16px;background:var(--m-surface,rgba(255,255,255,.97));border-bottom:1px solid var(--m-line,var(--metisa-line));color:var(--metisa-ink);font-size:14px;line-height:1.4;backdrop-filter:blur(8px)}
          .metisa-global-header *{box-sizing:border-box}
          .metisa-hl{display:flex;align-items:center;gap:8px;flex:1 1 0;min-width:max-content}
          .metisa-hc{display:flex;align-items:center;justify-content:center;gap:10px;flex:0 1 560px;min-width:0}
          .metisa-hr{display:flex;align-items:center;justify-content:flex-end;gap:8px;flex:1 1 0;min-width:max-content}
          .metisa-ibtn{flex:none;display:inline-grid;place-items:center;width:36px;height:36px;padding:0;border:1px solid transparent;border-radius:8px;background:transparent;color:#3d444c;font-size:15px;text-decoration:none;cursor:pointer}
          .metisa-ibtn:hover,.metisa-ibtn[aria-expanded=true]{background:rgba(0,0,0,.06);color:#17191c}
          .metisa-menu{border-color:#dcdfe3;background:#fff}
          .metisa-pop-wrap{position:relative;display:inline-flex;flex:none}
          .metisa-logo{flex:none;display:inline-grid;place-items:center;width:30px;height:30px;margin-left:4px;text-decoration:none}
          .metisa-logo img{display:block;width:28px;height:28px;border-radius:7px;object-fit:contain}
          .metisa-logo-m{display:grid;place-items:center;width:28px;height:28px;border-radius:7px;background:var(--m-brand,#25282d);color:#fff;font-size:15px;font-weight:800}
          .metisa-appname{max-width:200px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:var(--metisa-ink);font-size:17px;font-weight:750;letter-spacing:-.3px;text-decoration:none}
          .metisa-appname:hover{text-decoration:underline}
          .metisa-search{flex:1 1 auto;min-width:0;max-width:380px;margin:0}
          .metisa-search input{display:block;width:100%;height:36px;padding:0 12px;border:1px solid #dcdfe3;border-radius:8px;background:#f7f7f8;font-family:inherit;font-size:13px;color:var(--metisa-ink)}
          .metisa-search input:focus{outline:2px solid var(--m-ac-bd,#bcd0ee);background:#fff;border-color:var(--m-ac,#9db8e3)}
          .metisa-new{flex:none;height:36px;padding:0 16px;border:1px solid var(--m-ac,#2f6fed);border-radius:8px;background:var(--m-ac,#2f6fed);color:#fff;font-family:inherit;font-size:13px;font-weight:700;line-height:1;cursor:pointer;white-space:nowrap}
          .metisa-new:hover:not(:disabled){background:var(--m-ac-dk,#2760d3);border-color:var(--m-ac-dk,#2760d3)}
          .metisa-new:disabled{opacity:.45;cursor:default}
          .metisa-status{flex:none;max-width:200px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-size:12px;color:#707780}
          .metisa-status.err{color:#c0392b}
          .metisa-bell{position:relative}
          .metisa-badge{position:absolute;top:1px;right:0;min-width:16px;height:16px;padding:0 4px;border-radius:99px;background:#d93025;color:#fff;font-size:10px;font-weight:700;line-height:16px;text-align:center}
          .metisa-avatar{flex:none;display:inline-grid;place-items:center;width:34px;height:34px;padding:0;border:2px solid #fff;border-radius:50%;background:var(--m-ac,#2f6fed);color:#fff;font-family:inherit;font-size:15px;font-weight:700;line-height:1;box-shadow:0 0 0 1px var(--m-line,#dcdfe3);cursor:pointer;user-select:none}
          .metisa-avatar:hover,.metisa-avatar[aria-expanded=true]{box-shadow:0 0 0 2px var(--m-ac,#2f6fed)}
          .metisa-avatar.is-big{width:56px;height:56px;font-size:24px;cursor:default;box-shadow:0 0 0 1px var(--m-line,#dcdfe3)}
          .metisa-watch{height:28px;margin-left:6px;padding:0 11px;border:1px solid #cfd3d8;border-radius:7px;background:#fff;color:#3d444c;font-family:inherit;font-size:12px;font-weight:600;line-height:1;cursor:pointer;white-space:nowrap}
          .metisa-watch:hover{background:#f2f3f5}
          .metisa-watch.is-on{background:var(--m-ac,#2f6fed);border-color:var(--m-ac,#2f6fed);color:#fff}
          #metisa-watch-slot{display:inline-flex;align-items:center}
          .metisa-pop{position:absolute;top:42px;left:0;z-index:10001;min-width:230px;padding:6px;border:1px solid #dcdfe3;border-radius:10px;background:#fff;color:#25282d;box-shadow:0 8px 24px rgba(20,24,32,.18)}
          .metisa-pop[hidden]{display:none}
          .metisa-pop-fixed{position:fixed}
          .metisa-bl{position:fixed;inset:0;z-index:10000;background:rgba(0,0,0,.35);display:flex;align-items:center;justify-content:center;padding:16px}
          .metisa-bl-box{background:#fff;color:#25282d;width:560px;max-width:100%;max-height:80vh;border-radius:8px;display:flex;flex-direction:column;padding:14px;gap:10px;font:14px/1.5 sans-serif}
          .metisa-bl-head{display:flex;align-items:center;justify-content:space-between;gap:8px;font-weight:700}
          .metisa-bl-x{font:inherit;font-size:13px;padding:4px 12px;border:1px solid #bbb;border-radius:4px;background:#fafafa;cursor:pointer;color:inherit}
          .metisa-bl-list{overflow-y:auto;display:flex;flex-direction:column;gap:2px}
          .metisa-bl-row{display:flex;align-items:baseline;gap:8px;padding:7px 8px;border-radius:6px;color:inherit;text-decoration:none;flex-wrap:wrap}
          .metisa-bl-row:hover{background:#f2f3f5}
          .metisa-bl-row .k{font-size:11px;padding:1px 6px;border-radius:9px;background:#e8edf7;color:#2f4a8a;flex:none}
          .metisa-bl-row .k.board{background:#fdf0e1;color:#8a4b08}
          .metisa-bl-row .k.ticket{background:#e6f4ea;color:#1e6b34}
          .metisa-bl-row .n{font-weight:600;min-width:0;overflow-wrap:anywhere}
          .metisa-bl-row .m{font-size:12px;color:#6b778c;margin-left:auto}
          .metisa-bl-empty{color:#6b778c;padding:12px 4px}
          .metisa-toast{position:fixed;left:50%;bottom:20px;transform:translateX(-50%);background:#2f3640;color:#fff;padding:8px 16px;border-radius:6px;font:14px/1.5 sans-serif;z-index:10001;opacity:0;pointer-events:none;transition:opacity .2s;max-width:90vw}
          .metisa-toast.show{opacity:.96}
          .metisa-toast.err{background:#b3261e}
          .metisa-st-row{display:flex;align-items:center;gap:6px;min-width:0}
          .metisa-st-filter{flex:1;min-width:0;position:relative;display:block}
          .metisa-st-filter input{width:100%;box-sizing:border-box;padding-right:54px !important}
          .metisa-st-filter input::-webkit-search-cancel-button{display:none}
          .metisa-st-row .metisa-st-clear{position:absolute;right:3px;top:50%;transform:translateY(-50%);width:24px;height:24px;padding:0;border:0;border-radius:50%;background:transparent;color:#889;font-size:13px;line-height:1;cursor:pointer}
          .metisa-st-row .metisa-st-go{position:absolute;right:28px;top:50%;transform:translateY(-50%);width:24px;height:24px;padding:0;border:0;border-radius:50%;background:transparent;font-size:12px;line-height:1;cursor:pointer;opacity:.55}
          .metisa-st-row .metisa-st-go:hover,.metisa-st-row .metisa-st-go.on{opacity:1;background:rgba(0,0,0,.08)}
          .metisa-st-row .metisa-st-clear:hover{background:rgba(0,0,0,.08);color:#333}
          .metisa-st-menuwrap{position:relative;flex:none}
          .metisa-st-row .metisa-st-btn{width:32px;height:32px;padding:0 0 5px;border:1px solid #bbb;border-radius:4px;background:#fafafa;color:#333;font:inherit;font-size:20px;line-height:1;cursor:pointer}
          .metisa-st-row .metisa-st-btn:hover,.metisa-st-btn[aria-expanded="true"]{background:var(--m-ac-bg,#e3ecff);border-color:var(--m-ac,#2f6fed)}
          .metisa-st-row .metisa-st-menu{position:absolute;z-index:30;top:100%;right:0;margin-top:2px;min-width:190px;padding:6px;background:#fff;border:1px solid #dcdfe3;border-radius:10px;box-shadow:0 8px 24px rgba(20,24,32,.18)}
          .metisa-st-row .metisa-st-menu[hidden]{display:none}
          .metisa-st-row .metisa-st-item{display:block;width:100%;padding:8px 12px;border:0;border-radius:7px;background:transparent;color:#25282d;font:inherit;font-size:13px;text-align:left;cursor:pointer;white-space:nowrap}
          .metisa-st-row .metisa-st-item:hover,.metisa-st-item:focus-visible{background:#f2f3f5;outline:none}
          .metisa-st-row .metisa-st-label{padding:6px 12px 2px;font-size:11px;color:#7a828c;font-weight:700}
          .metisa-st-row .metisa-st-sep{height:1px;margin:5px 4px;background:#eceef0}
          .metisa-st-sort::before{content:'';display:inline-block;width:1.3em}
          .metisa-st-sort.on{font-weight:700;color:var(--m-ac-tx,#1a4fc4)}
          .metisa-st-sort.on::before{content:'✓'}
          .metisa-rv-day{margin:16px 0 4px;padding-bottom:3px;font-size:13px;font-weight:bold;color:var(--metisa-muted);border-bottom:1px solid var(--metisa-line)}
          .metisa-rv-row{display:flex;align-items:baseline;gap:10px;padding:7px 4px;border-bottom:1px dashed var(--metisa-line);cursor:pointer;border-radius:4px}
          .metisa-rv-row:hover,.metisa-rv-row:focus-visible{background:var(--m-ac-bg,#f2f6ff);outline:none}
          .metisa-rv-time{flex:none;width:44px;font-size:12px;color:var(--metisa-muted);font-variant-numeric:tabular-nums}
          .metisa-rv-main{flex:1;min-width:0}
          .metisa-rv-title{font-size:15px;color:var(--m-ac-tx,#1a4fb8);word-break:break-all}
          .metisa-rv-sub{display:block;font-size:11px;color:var(--metisa-muted);margin-top:1px}
          .metisa-rv-empty{padding:24px 4px;color:var(--metisa-muted)}
          .metisa-pop-item{display:block;width:100%;padding:9px 12px;border:0;border-radius:7px;background:transparent;color:inherit;font-family:inherit;font-size:13px;text-align:left;cursor:pointer;white-space:nowrap}
          .metisa-pop-item:hover:not(:disabled),.metisa-pop-item:focus-visible{background:#f2f3f5;outline:none}
          .metisa-pop-item:disabled{opacity:.45;cursor:default}
          .metisa-app{display:flex;align-items:center;gap:11px;padding:8px 10px;border-radius:8px;color:inherit;text-decoration:none}
          .metisa-app:hover,.metisa-app:focus-visible{background:#f2f3f5;outline:none}
          .metisa-app.is-active{background:var(--m-ac-bg,#eef2fb)}
          .metisa-app strong{display:block;font-size:14px}.metisa-app small{display:block;color:#707780;font-size:11px}
          .metisa-app-chip{flex:none;display:grid;place-items:center;width:30px;height:30px;border-radius:8px;background:var(--m-ac,#2f6fed);color:#fff;font-size:14px;font-weight:800}
          .metisa-backdrop{position:fixed;inset:0;z-index:10002;background:rgba(20,24,32,.28);opacity:0;visibility:hidden;transition:opacity .2s,visibility 0s .2s}
          .metisa-backdrop.is-open{opacity:1;visibility:visible;transition:opacity .2s}
          .metisa-drawer{position:fixed;top:0;right:0;bottom:0;z-index:10003;box-sizing:border-box;width:360px;max-width:92vw;overflow-y:auto;background:#fff;color:#25282d;font-size:14px;line-height:1.5;box-shadow:-8px 0 28px rgba(20,24,32,.2);transform:translateX(100%);visibility:hidden;transition:transform .2s,visibility 0s .2s}
          .metisa-drawer.is-open{transform:none;visibility:visible;transition:transform .2s}
          .metisa-drawer *{box-sizing:border-box}
          .mu-head{display:flex;align-items:center;gap:14px;padding:18px 16px 16px;border-bottom:1px solid #e5e7eb;background:var(--m-surface,#f7f7f8)}
          .mu-who{min-width:0;flex:1}.mu-who strong{display:block;font-size:17px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
          .mu-sub{color:#707780;font-size:12px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
          .mu-sec{padding:16px;border-bottom:1px solid #eceef0}
          .mu-sec h3{margin:0 0 10px;font-size:13px;font-weight:700}.mu-cur{font-weight:600;color:#707780}
          .mu-modes{display:flex;flex-wrap:wrap;gap:6px;margin-bottom:12px}
          .mu-mode{display:inline-flex;align-items:center;gap:7px;padding:6px 10px;border:1px solid #dcdfe3;border-radius:99px;background:#fff;color:inherit;font-family:inherit;font-size:12px;cursor:pointer}
          .mu-mode i{width:14px;height:14px;border-radius:50%;border:1px solid rgba(0,0,0,.2)}
          .mu-mode:hover{background:#f2f3f5}
          .mu-mode.is-on{border-color:var(--m-ac,#2f6fed);box-shadow:0 0 0 1px var(--m-ac,#2f6fed);font-weight:700}
          .mu-grid{display:grid;grid-template-columns:repeat(6,1fr);gap:10px;justify-items:center}
          .mu-sw{width:36px;height:36px;padding:0;border:3px solid #fff;border-radius:50%;box-shadow:0 0 0 1px rgba(0,0,0,.2);cursor:pointer;color:#fff;font-size:16px;line-height:1}
          .mu-sw:hover{box-shadow:0 0 0 2px #707780}
          .mu-sw.is-on{box-shadow:0 0 0 2px #25282d}
          .mu-sw.is-on::after{content:'✓';text-shadow:0 0 3px rgba(0,0,0,.6)}
          .mu-sec label{display:block;margin:10px 0 3px;color:#59616b;font-size:12px;font-weight:600}
          .mu-sec input[type=text],.mu-sec textarea{display:block;width:100%;padding:7px 10px;border:1px solid #dcdfe3;border-radius:7px;background:#fff;color:inherit;font-family:inherit;font-size:13px}
          .mu-sec textarea{resize:vertical}
          .mu-sec input:focus,.mu-sec textarea:focus{outline:2px solid var(--m-ac-bd,#bcd0ee);border-color:var(--m-ac,#9db8e3)}
          .mu-row{display:flex;align-items:center;gap:10px;margin-top:12px}
          .mu-primary{height:34px;padding:0 18px;border:0;border-radius:8px;background:var(--m-ac,#2f6fed);color:#fff;font-family:inherit;font-size:13px;font-weight:700;cursor:pointer}
          .mu-primary:hover{background:var(--m-ac-dk,#2760d3)}
          .mu-msg{color:#707780;font-size:12px}
          .mu-links{display:flex;flex-direction:column;gap:6px}.mu-links a{color:var(--m-ac-tx,#2f6fed);text-decoration:none;font-size:13px}.mu-links a:hover{text-decoration:underline}
          .mu-foot{padding:16px}
          .mu-logout{display:block;padding:9px;border:1px solid #dcdfe3;border-radius:8px;color:#b3261e;font-weight:700;text-align:center;text-decoration:none}
          .mu-logout:hover{background:#fdf1f0}
          @media(max-width:760px){
            .metisa-global-header{flex-wrap:wrap;gap:6px 8px;padding:6px 10px}
            .metisa-hl{flex:1 1 auto;min-width:0}.metisa-hr{flex:0 0 auto;min-width:0}
            .metisa-hc{order:3;flex:1 1 100%;justify-content:stretch}.metisa-search{max-width:none}
            .metisa-appname{font-size:15px;max-width:110px}
            .metisa-status{display:none}
          }
        </style>
      HTML
    end

    # タブのアイコン（favicon）。Wikiは自前で出しているので、まだ無いページにだけ足す
    # （ログイン前の画面・エラー画面も含め、すべてのページで同じアイコンが出るようにする）
    def icon_tags
      d = esc(icon_base)
      [%(<link rel="icon" href="#{d}favicon.ico" sizes="any">),
       %(<link rel="icon" type="image/png" sizes="48x48" href="#{d}favicon-48.png">),
       %(<link rel="icon" type="image/png" sizes="96x96" href="#{d}favicon-96.png">),
       %(<link rel="icon" type="image/png" sizes="192x192" href="#{d}favicon-192.png">),
       %(<link rel="apple-touch-icon" href="#{d}apple-touch-icon.png">)].join("\n")
    end

    def with_icons(html)
      return html unless html.to_s.match?(/<head\b/i)
      return html if html.to_s.match?(/<link\b[^>]*\brel\s*=\s*["'](?:shortcut\s+)?icon["']/i)
      html.sub(/<head\b[^>]*>/i) { |tag| tag + "\n" + icon_tags }
    end

    def inject(html, email, active_app = current_app, tools: nil)
      html = with_icons(html)
      return html unless email && !email.to_s.empty?
      return html unless html.to_s.match?(/<html\b/i) && html.to_s.match?(/<body\b/i)
      result = html.dup
      # テーマは、サーバー側で <html> に付ける（ページを開いた瞬間から適用され、ちらつかない）
      theme = Metisa::Users.theme(email)
      result.sub!(/<html\b([^>]*)>/i) { "<html#{Regexp.last_match(1).gsub(/\sdata-theme=("[^"]*"|'[^']*')/i, '')} data-theme=\"#{theme}\">" }
      unless result.match?(/id=["']metisa-global-ui["']/i)
        result.sub!(/<head\b[^>]*>/i) { |tag| tag + stylesheet }
      end
      result.sub!(/<body\b[^>]*>/i) { |tag| tag + header(email, active_app, tools) }
      result
    end
  end
end
