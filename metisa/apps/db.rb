require 'cgi'
require 'json'
require 'net/http'
require 'openssl'
require 'securerandom'
require 'uri'
require 'date'

# frozen_string_literal: true
module DbApp
  extend self
  BASE_DIR       = File.expand_path('..', File.dirname(__FILE__))
  DATA_DIR       = File.join(BASE_DIR, 'data', 'db')
  CONFIG_PATH    = File.join(BASE_DIR, 'config', 'config.json')
  NAME_RE        = /\A[A-Za-z0-9_\-]{1,50}\z/   # スキーマ・テーブル・要素のキー・オブジェクトIDに使える文字

  FIELD_TYPES    = %w[text longtext number bool date select].freeze
  MAX_FIELDS     = 100        # 1テーブルあたりの要素の定義数
  MAX_ITEMS      = 5000       # 1テーブルあたりのオブジェクト数
  MAX_ITEM_BYTES = 200_000    # 1オブジェクトの大きさ
  MAX_BYTES      = 1_000_000  # 1回の送信の大きさ
  TEXT_MAX       = 1000
  LONGTEXT_MAX   = 20_000
  MAX_SAFE_INT   = 9_007_199_254_740_991   # ブラウザ(JS)で正確に扱える整数の上限

  # ---------- 設定 ----------

  def config
    @config ||= JSON.parse(File.read(CONFIG_PATH, encoding: 'utf-8'))
  end

  def allowed?(email)
    Metisa::Auth.allowed?(email)
  end

  def current_email(cgi)
    Metisa::Auth.current_email(cgi)
  end

  # ---------- Cookie / レスポンス ----------

  def script_dir
    File.dirname(ENV.fetch('SCRIPT_NAME', '/'))
  end

  def script_path
    ENV.fetch('SCRIPT_NAME', '/')
  end

  # <script> の中へ安全に埋め込める JSON 文字列にする
  def js_literal(value)
    Metisa::Http.js_literal(value)
  end

  def valid_name?(name)
    Metisa::Input.valid_name?(name)
  end

  # URL で指定された「スキーマ・テーブル・オブジェクトID」（形式が正しいものだけ）
  def requested_target(cgi)
    { 's' => cgi['s'].to_s, 'o' => cgi['o'].to_s, 'id' => cgi['id'].to_s }
      .map { |k, v| [k, valid_name?(v) ? v : ''] }.to_h
  end

  def target_query(t)
    t = t.reject { |_, v| v.empty? }
    t['s'] ? URI.encode_www_form(t) : ''   # スキーマが無ければ、テーブル以下だけ指定されても意味がない
  end


  def send_json(cgi, obj, status = nil, cookies = nil)
    Metisa::Http.send_json(cgi, obj, status, cookies)
  end

  def js_json(value)
    Metisa::Http.js_json(value)
  end

  def post_only(cgi)
    Metisa::Http.post_only(cgi)
  end

  def same_origin?
    Metisa::Http.same_origin?
  end

  def bad(cgi, message, status = 'BAD_REQUEST')
    send_json(cgi, { ok: false, error: message }, status)
  end

  def send_html(cgi, body, status = nil)
    Metisa::Http.send_html(cgi, body, status)
  end

  def send_redirect(cgi, location, cookies = [])
    Metisa::Http.send_redirect(cgi, location, cookies)
  end

  def html_message(title, body)
    Metisa::Http.html_message(title, body)
  end

  # ---------- ファイル操作 ----------

  def now_text
    Time.now.strftime('%Y-%m-%d %H:%M:%S')
  end

  def schema_dir(s)         File.join(DATA_DIR, s) end
  def schema_meta_path(s)   File.join(schema_dir(s), 'schema.json') end
  def objects_dir(s, o)     File.join(schema_dir(s), o) end
  def objects_meta_path(s, o) File.join(objects_dir(s, o), 'objects.json') end
  def items_dir(s, o)       File.join(objects_dir(s, o), 'items') end
  def item_path(s, o, id)   File.join(items_dir(s, o), "#{id}.json") end

  def schema_exists?(s)
    valid_name?(s) && File.file?(schema_meta_path(s))
  end

  def objects_exists?(s, o)
    schema_exists?(s) && valid_name?(o) && File.file?(objects_meta_path(s, o))
  end

  def read_json(path, default = nil)
    Metisa::Storage.read_json(path, default)
  end

  # 一時ファイル書き込み＋原子的な置き換えを共通ストレージに委譲
  def write_json(path, obj)
    Metisa::Storage.write_json(path, obj, true)
  end

  def ensure_dir(path)
    Metisa::Storage.ensure_dir(path)
  end

  # 書き込みは1つずつ順番に行う
  def with_lock(&block)
    ensure_dir(DATA_DIR)
    Metisa::Storage.with_lock(File.join(DATA_DIR, '.lock'), &block)
  end

  def list_schemas
    Dir.children(DATA_DIR).select { |n| schema_exists?(n) }.sort
  rescue SystemCallError
    []
  end

  def list_objects(s)
    Dir.children(schema_dir(s)).select { |n| objects_exists?(s, n) }.sort
  rescue SystemCallError
    []
  end

  # オブジェクトIDは日時で採番するので、名前順＝作成順になる
  def item_ids(s, o)
    Dir.glob(File.join(items_dir(s, o), '*.json')).map { |f| File.basename(f, '.json') }
       .select { |n| valid_name?(n) }.sort
  end

  def read_item(s, o, id)
    it = read_json(item_path(s, o, id))
    it.is_a?(Hash) ? it : nil
  end

  def new_item_id(s, o)
    Metisa::Input.new_id { |id| File.exist?(item_path(s, o, id)) }
  end

  # 削除は、data/.trash/ へ移すだけ
  def trash_move(path, label)
    Metisa::Trash.move(File.join(DATA_DIR, '.trash'), path, "#{SecureRandom.hex(2)}_#{label}")
  end

  # ---------- 入力の整形・検証 ----------

  def clean_text(raw, multiline: false)
    Metisa::Input.text(raw, multiline: multiline)
  end

  def clean_label(raw, max, fallback)
    Metisa::Input.label(raw, max, fallback)
  end

  # 画面から base64 の JSON で受け取る（記号を含むPOSTがWAF等に弾かれるのを避けるため。wiki と同じ方式）
  def read_payload(cgi, max = MAX_BYTES)
    raw = cgi['json64'].to_s.unpack1('m')
    return nil if raw.nil? || raw.empty? || raw.bytesize > max
    data = JSON.parse(raw.force_encoding('UTF-8').scrub)
    data.is_a?(Hash) ? data : nil
  rescue JSON::ParserError, ArgumentError
    nil
  end

  # 要素の定義（キー・名前・型・必須・一意・選択肢）を検証する。戻り値は [定義の配列, エラー文]
  def clean_fields(raw)
    return [nil, '要素の定義が不正です'] unless raw.is_a?(Array)
    return [nil, "要素は#{MAX_FIELDS}個までです"] if raw.size > MAX_FIELDS
    seen = {}
    out = []
    raw.each_with_index do |f, i|
      return [nil, "#{i + 1}番目の要素の定義が不正です"] unless f.is_a?(Hash)
      key = f['key'].to_s.strip
      unless valid_name?(key)
        return [nil, "#{i + 1}番目の要素のキーは、半角英数字・_・-（50文字まで）で入力してください"]
      end
      return [nil, "キー「#{key}」が重複しています"] if seen[key]
      seen[key] = true
      type = f['type'].to_s
      return [nil, "キー「#{key}」の型が不正です"] unless FIELD_TYPES.include?(type)
      opts = []
      if type == 'select'
        src = f['options'].is_a?(Array) ? f['options'] : []
        opts = src.map { |x| clean_label(x, 50, '') }.reject(&:empty?).uniq
        return [nil, "キー「#{key}」の選択肢を入力してください"] if opts.empty?
        return [nil, "キー「#{key}」の選択肢は100個までです"] if opts.size > 100
      end
      out << { 'key' => key,
               'label' => clean_label(f['label'], 50, key),
               'type' => type,
               'required' => type != 'bool' && f['required'] == true,
               'unique' => !%w[bool longtext].include?(type) && f['unique'] == true,
               'options' => opts }
    end
    [out, nil]
  end

  NUMBER_RE = /\A[+-]?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?\z/

  # 要素1つ分の値を、定義の型に合わせて整える。戻り値は [値, エラー文]。空は nil
  def coerce_value(f, raw)
    label = f['label']
    if f['type'] == 'bool'
      return [raw, nil] if raw == true || raw == false
      return [%w[true 1 on].include?(raw.to_s.downcase), nil]
    end
    return [nil, nil] if raw.nil? || (raw.is_a?(String) && raw.strip.empty?)
    return [nil, "「#{label}」の値が不正です"] if raw.is_a?(Hash) || raw.is_a?(Array)

    case f['type']
    when 'number'
      if raw.is_a?(Numeric)
        n = raw
      else
        s = raw.to_s.strip
        return [nil, "「#{label}」は数値で入力してください"] unless s.match?(NUMBER_RE)
        n = s.match?(/\A[+-]?\d+\z/) ? Integer(s, 10) : Float(s)
      end
      return [nil, "「#{label}」は数値で入力してください"] if n.is_a?(Float) && !n.finite?
      return [nil, "「#{label}」の値が大きすぎます"] if n.abs > MAX_SAFE_INT
      [n, nil]
    when 'date'
      s = raw.to_s.strip
      m = s.match(/\A(\d{4})-(\d{2})-(\d{2})\z/)
      return [nil, "「#{label}」は YYYY-MM-DD の形式で入力してください"] unless m && Date.valid_date?(m[1].to_i, m[2].to_i, m[3].to_i)
      [s, nil]
    when 'select'
      s = raw.to_s.strip
      return [nil, "「#{label}」は選択肢の中から選んでください"] unless f['options'].include?(s)
      [s, nil]
    when 'longtext'
      s = clean_text(raw, multiline: true)
      return [nil, "「#{label}」が長すぎます（#{LONGTEXT_MAX}文字まで）"] if s.length > LONGTEXT_MAX
      [s.strip.empty? ? nil : s, nil]
    else
      s = clean_text(raw).strip
      return [nil, "「#{label}」が長すぎます（#{TEXT_MAX}文字まで）"] if s.length > TEXT_MAX
      [s.empty? ? nil : s, nil]
    end
  end

  # ---------- スキーマ ----------

  def handle_tree(cgi)
    list = list_schemas.map do |s|
      m = read_json(schema_meta_path(s), {})
      objs = list_objects(s).map do |o|
        om = read_json(objects_meta_path(s, o), {})
        { id: o, title: om['title'].to_s.empty? ? o : om['title'], description: om['description'].to_s,
          count: item_ids(s, o).size, fields: Array(om['fields']).size }
      end
      { id: s, title: m['title'].to_s.empty? ? s : m['title'], description: m['description'].to_s, objects: objs }
    end
    send_json(cgi, { ok: true, schemas: list })
  end

  # 最近更新された要素（全テーブル横断・新しい順）。ホームの「最近の更新」用
  RECENT_MAX = 40

  def handle_recent(cgi)
    files = []
    list_schemas.each do |s|
      list_objects(s).each do |o|
        item_ids(s, o).each { |id| files << [File.mtime(item_path(s, o, id)).to_i, s, o, id] }
      end
    end
    rows = files.sort_by { |f| -f[0] }.first(RECENT_MAX).map do |mtime, s, o, id|
      it = read_item(s, o, id) or next nil
      sm = read_json(schema_meta_path(s), {})
      om = read_json(objects_meta_path(s, o), {})
      first = Array(om['fields']).map { |f| it['elements'].is_a?(Hash) ? it['elements'][f['key']] : nil }.find { |v| !v.nil? && v.to_s.strip != '' }
      { s: s, o: o, id: id, label: (first.is_a?(Array) ? first.join(', ') : first).to_s[0, 80],
        schema: sm['title'].to_s.empty? ? s : sm['title'], table: om['title'].to_s.empty? ? o : om['title'],
        updated: (it['updated'].to_s =~ /\A\d{4}-\d\d-\d\d/ ? it['updated'].to_s : Time.at(mtime).strftime('%Y-%m-%d %H:%M:%S')),
        updated_by: it['updated_by'].to_s }
    end.compact
    send_json(cgi, { ok: true, items: rows })
  end

  def handle_schema_save(cgi)
    return unless post_only(cgi)

    s        = cgi['id'].to_s
    creating = cgi['create'].to_s == '1'
    return bad(cgi, 'IDは、半角英数字・_・-（50文字まで）で入力してください') unless valid_name?(s)

    title = clean_label(cgi['title'], 100, s)
    desc  = clean_text(cgi['description'], multiline: true).strip[0, 500].to_s

    with_lock do
      exists = schema_exists?(s)
      if creating
        return bad(cgi, "スキーマ「#{s}」はすでにあります") if exists
        ensure_dir(schema_dir(s))
      else
        return bad(cgi, 'スキーマが見つかりません', 'NOT_FOUND') unless exists
      end
      meta = read_json(schema_meta_path(s), {})
      write_json(schema_meta_path(s), meta.merge('title' => title, 'description' => desc,
                                                 'created' => meta['created'] || now_text))
    end
    send_json(cgi, { ok: true, id: s })
  end

  def handle_schema_delete(cgi)
    return unless post_only(cgi)

    s = cgi['id'].to_s
    with_lock do
      return bad(cgi, 'スキーマが見つかりません', 'NOT_FOUND') unless schema_exists?(s)
      trash_move(schema_dir(s), s)
    end
    send_json(cgi, { ok: true, id: s })
  end

  # ---------- テーブル ----------

  def handle_objects_save(cgi)
    return unless post_only(cgi)

    s        = cgi['s'].to_s
    o        = cgi['id'].to_s
    creating = cgi['create'].to_s == '1'
    return bad(cgi, 'スキーマが見つかりません', 'NOT_FOUND') unless schema_exists?(s)
    return bad(cgi, 'IDは、半角英数字・_・-（50文字まで）で入力してください') unless valid_name?(o)

    payload = read_payload(cgi)
    return bad(cgi, '送信内容が不正です') unless payload
    fields, err = clean_fields(payload['fields'])
    return bad(cgi, err) if err

    title = clean_label(payload['title'], 100, o)
    desc  = clean_text(payload['description'], multiline: true).strip[0, 500].to_s

    with_lock do
      exists = objects_exists?(s, o)
      if creating
        return bad(cgi, "テーブル「#{o}」はすでにあります") if exists
        ensure_dir(objects_dir(s, o))
        ensure_dir(items_dir(s, o))
      else
        return bad(cgi, 'テーブルが見つかりません', 'NOT_FOUND') unless exists
      end
      meta = read_json(objects_meta_path(s, o), {})
      write_json(objects_meta_path(s, o), meta.merge('title' => title, 'description' => desc, 'fields' => fields,
                                                      'created' => meta['created'] || now_text))
    end
    send_json(cgi, { ok: true, id: o })
  end

  def handle_objects_delete(cgi)
    return unless post_only(cgi)

    s = cgi['s'].to_s
    o = cgi['id'].to_s
    with_lock do
      return bad(cgi, 'テーブルが見つかりません', 'NOT_FOUND') unless objects_exists?(s, o)
      trash_move(objects_dir(s, o), "#{s}__#{o}")
    end
    send_json(cgi, { ok: true, id: o })
  end

  # ---------- オブジェクト ----------

  def item_json(it)
    { id: it['id'], elements: it['elements'].is_a?(Hash) ? it['elements'] : {}, rev: it['rev'].to_i,
      created: it['created'].to_s, created_by: it['created_by'].to_s,
      updated: it['updated'].to_s, updated_by: it['updated_by'].to_s }
  end

  def objects_json(s, o, meta)
    { id: o, title: meta['title'].to_s.empty? ? o : meta['title'], description: meta['description'].to_s,
      fields: Array(meta['fields']) }
  end

  def handle_items(cgi)
    s = cgi['s'].to_s
    o = cgi['o'].to_s
    return bad(cgi, 'テーブルが見つかりません', 'NOT_FOUND') unless objects_exists?(s, o)

    meta  = read_json(objects_meta_path(s, o), {})
    smeta = read_json(schema_meta_path(s), {})
    items = item_ids(s, o).map { |id| read_item(s, o, id) }.compact.map { |it| item_json(it) }
    send_json(cgi, { ok: true, schema: { id: s, title: smeta['title'].to_s.empty? ? s : smeta['title'] },
                     objects: objects_json(s, o, meta), items: items })
  end

  # 入力された値（キー => 値）を、定義に沿って検証・整形する。戻り値は [要素, エラー文の配列]
  def build_elements(fields, src)
    elements = {}
    errors   = []
    fields.each do |f|
      v, e = coerce_value(f, src[f['key']])
      if e
        errors << e
      elsif v.nil? && f['required']
        errors << "「#{f['label']}」は必須です"
      elsif !v.nil?
        elements[f['key']] = v
      end
    end
    errors << 'オブジェクトが大きすぎます' if errors.empty? && JSON.generate(elements).bytesize > MAX_ITEM_BYTES
    [elements, errors]
  end

  def handle_item_save(cgi, email)
    return unless post_only(cgi)

    s  = cgi['s'].to_s
    o  = cgi['o'].to_s
    id = cgi['id'].to_s
    return bad(cgi, 'テーブルが見つかりません', 'NOT_FOUND') unless objects_exists?(s, o)
    return bad(cgi, 'IDが不正です') unless id.empty? || valid_name?(id)

    payload = read_payload(cgi)
    return bad(cgi, '送信内容が不正です') unless payload && payload['elements'].is_a?(Hash)

    fields = Array(read_json(objects_meta_path(s, o), {})['fields'])
    elements, errors = build_elements(fields, payload['elements'])
    return bad(cgi, errors.join(' / ')) unless errors.empty?

    with_lock do
      existing = id.empty? ? nil : read_item(s, o, id)
      if id.empty?
        return bad(cgi, "オブジェクトは#{MAX_ITEMS}件までです") if item_ids(s, o).size >= MAX_ITEMS
      else
        return bad(cgi, 'オブジェクトが見つかりません', 'NOT_FOUND') unless existing
        # 画面を開いたあとに、ほかで更新されていたら上書きしない
        if cgi['rev'].to_s != existing['rev'].to_i.to_s
          return bad(cgi, '開いたあとに、ほかで更新されています。開き直してください', '409 Conflict')
        end
      end

      # 一意（unique）の要素は、ほかのオブジェクトと値が重複しないこと
      uniq = fields.select { |f| f['unique'] && !elements[f['key']].nil? }
      unless uniq.empty?
        others = item_ids(s, o).reject { |x| x == id }.map { |x| read_item(s, o, x) }.compact
        uniq.each do |f|
          v = elements[f['key']]
          if others.any? { |it| it['elements'].is_a?(Hash) && it['elements'][f['key']] == v }
            return bad(cgi, "「#{f['label']}」の値「#{v}」は、すでに使われています", '409 Conflict')
          end
        end
      end

      ensure_dir(items_dir(s, o))
      id = new_item_id(s, o) if id.empty?
      item = if existing
               existing.merge('elements' => elements, 'rev' => existing['rev'].to_i + 1,
                              'updated' => now_text, 'updated_by' => email)
             else
               { 'id' => id, 'elements' => elements, 'rev' => 1, 'created' => now_text, 'created_by' => email,
                 'updated' => now_text, 'updated_by' => email }
             end
      write_json(item_path(s, o, id), item)
      return send_json(cgi, { ok: true, item: item_json(item) })
    end
  end

  # まとめて取り込む。1件でも誤りがあれば、何も取り込まない。
  # 行の id が既存のオブジェクトと一致すれば更新、それ以外は新規作成（IDは自動採番）。
  IMPORT_MAX_BYTES = 8_000_000
  IMPORT_MAX_ERRORS = 20

  def handle_items_import(cgi, email)
    return unless post_only(cgi)

    s = cgi['s'].to_s
    o = cgi['o'].to_s
    return bad(cgi, 'テーブルが見つかりません', 'NOT_FOUND') unless objects_exists?(s, o)

    payload = read_payload(cgi, IMPORT_MAX_BYTES)
    rows = payload && payload['rows']
    return bad(cgi, '送信内容が不正です') unless rows.is_a?(Array)
    return bad(cgi, '取り込むデータがありません') if rows.empty?
    return bad(cgi, "一度に取り込めるのは#{MAX_ITEMS}件までです") if rows.size > MAX_ITEMS

    fields = Array(read_json(objects_meta_path(s, o), {})['fields'])
    errors = []
    plan   = []   # [既存のID or nil, 要素]
    rows.each_with_index do |row, i|
      unless row.is_a?(Hash) && row['elements'].is_a?(Hash)
        errors << "#{i + 1}件目: データが不正です"
        next
      end
      els, errs = build_elements(fields, row['elements'])
      errs.each { |e| errors << "#{i + 1}件目: #{e}" }
      plan << [row['id'].to_s, els]
    end

    with_lock do
      current = {}
      item_ids(s, o).each { |id| (it = read_item(s, o, id)) && current[id] = it }
      final = current.map { |id, it| [id, it['elements'].is_a?(Hash) ? it['elements'] : {}] }.to_h
      seq = 0
      stamp = Time.now.strftime('%Y%m%d-%H%M%S')
      targets = plan.map do |pid, els|
        if current.key?(pid)
          final[pid] = els
          [pid, els, true]
        else
          seq += 1
          id = format('%s-%04x%s', stamp, seq, SecureRandom.hex(1))   # 取り込み順に並ぶIDにする
          final[id] = els
          [id, els, false]
        end
      end
      if errors.empty? && final.size > MAX_ITEMS
        errors << "オブジェクトは#{MAX_ITEMS}件までです（取り込み後に #{final.size} 件になります）"
      end
      # 一意（unique）の要素は、取り込み後の全体で重複しないこと
      fields.select { |f| f['unique'] }.each do |f|
        counts = Hash.new(0)
        final.each_value { |e| counts[e[f['key']]] += 1 unless e[f['key']].nil? }
        targets.each_with_index do |(_, els, _), i|
          v = els[f['key']]
          errors << "#{i + 1}件目: 「#{f['label']}」の値「#{v}」が重複しています" if !v.nil? && counts[v] > 1
        end
      end
      unless errors.empty?
        more = errors.size > IMPORT_MAX_ERRORS ? "\n…ほか #{errors.size - IMPORT_MAX_ERRORS} 件の誤りがあります" : ''
        return bad(cgi, "取り込みを中止しました（何も変更していません）\n" + errors.first(IMPORT_MAX_ERRORS).join("\n") + more)
      end

      ensure_dir(items_dir(s, o))
      created = updated = 0
      targets.each do |id, els, exists|
        item = if exists
                 current[id].merge('elements' => els, 'rev' => current[id]['rev'].to_i + 1,
                                   'updated' => now_text, 'updated_by' => email)
               else
                 { 'id' => id, 'elements' => els, 'rev' => 1, 'created' => now_text, 'created_by' => email,
                   'updated' => now_text, 'updated_by' => email }
               end
        write_json(item_path(s, o, id), item)
        exists ? updated += 1 : created += 1
      end
      return send_json(cgi, { ok: true, created: created, updated: updated })
    end
  end

  def handle_item_delete(cgi)
    return unless post_only(cgi)

    s  = cgi['s'].to_s
    o  = cgi['o'].to_s
    id = cgi['id'].to_s
    with_lock do
      return bad(cgi, 'オブジェクトが見つかりません', 'NOT_FOUND') unless objects_exists?(s, o) && valid_name?(id) && File.file?(item_path(s, o, id))
      trash_move(item_path(s, o, id), "#{s}__#{o}__#{id}.json")
    end
    send_json(cgi, { ok: true, id: id })
  end

  # ---------- SQL（読み取り専用の SELECT だけ。自前の字句解析・構文解析で、eval などは使わない） ----------
  #
  #   SELECT 列, 列 AS 別名 | *  FROM スキーマ.テーブル
  #     [WHERE 条件]  [ORDER BY 列 [ASC|DESC], ...]  [LIMIT 件数 [OFFSET 開始位置]]
  #
  #   条件: = != <> < <= > >=   LIKE（% _ 。英字は大小を区別しない）   IN (...)   BETWEEN a AND b   IS [NOT] NULL
  #         AND / OR / NOT / ( )     値: '文字列'  数値  TRUE  FALSE  NULL
  #   列: 要素のキーまたは表示名（記号やハイフンを含むときは "…" で囲む）。
  #       システム列: _id  _created  _updated  _created_by  _updated_by
  #   空欄(NULL)は、= < > などの比較で常に偽。空欄かどうかは IS NULL / IS NOT NULL で調べる。

  SqlError = Metisa::Sql::SqlError   # 共通のSQLエンジン（lib/sql.rb）の例外

  # SQL を実行して、{ table:, columns:, rows:, total: } を返す。誤りは SqlError
  def run_sql(sql)
    Metisa::Sql.run(sql, self)
  end

  def handle_query(cgi)
    return unless post_only(cgi)

    # SQL の文字列は、WAF（SQLインジェクション対策）に弾かれないよう base64 で受け取る
    sql = cgi['sql64'].to_s.unpack1('m').to_s
    send_json(cgi, run_sql(sql).merge(ok: true))
  rescue SqlError => e
    bad(cgi, e.message)
  end

  # ---------- エクスポート ----------

  # 表計算ソフトで式として実行されないよう、= + - @ で始まる文字列には ' を付ける（CSVのみ）
  def csv_cell(v)
    s = v.nil? ? '' : v.to_s
    s = "'" + s if v.is_a?(String) && s.match?(/\A[=+\-@\t\r]/)
    s.match?(/[",\r\n]/) ? '"' + s.gsub('"', '""') + '"' : s
  end

  def handle_export(cgi)
    s = cgi['s'].to_s
    o = cgi['o'].to_s
    return bad(cgi, 'テーブルが見つかりません', 'NOT_FOUND') unless objects_exists?(s, o)

    meta   = read_json(objects_meta_path(s, o), {})
    fields = Array(meta['fields'])
    items  = item_ids(s, o).map { |id| read_item(s, o, id) }.compact
    if cgi['format'].to_s == 'json'
      body = JSON.pretty_generate('schema' => s, 'objects' => o, 'title' => meta['title'].to_s, 'fields' => fields,
                                  'items' => items.map { |it| { 'id' => it['id'], 'elements' => it['elements'],
                                                                'created' => it['created'], 'updated' => it['updated'] } })
      type = 'application/json; charset=utf-8'
      ext  = 'json'
    else
      head = ['id'] + fields.map { |f| f['key'] } + %w[created updated]
      rows = items.map do |it|
        el = it['elements'].is_a?(Hash) ? it['elements'] : {}
        [it['id']] + fields.map { |f| el[f['key']] } + [it['created'], it['updated']]
      end
      body = "﻿" + ([head] + rows).map { |r| r.map { |c| csv_cell(c) }.join(',') }.join("\r\n") + "\r\n"   # BOM付き（Excel用）
      type = 'text/csv; charset=utf-8'
      ext  = 'csv'
    end
    cgi.out('type' => type, 'Cache-Control' => 'no-store',
            'Content-Disposition' => %(attachment; filename="#{s}_#{o}.#{ext}")) { body }
  end

  # ---------- 画面 ----------

  LOGIN_PAGE = <<~'HTML'
  <!DOCTYPE html>
  <html lang="ja">
  <head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>db - ログイン</title>
  <style>
    body { margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center;
           font-family: -apple-system, "Hiragino Sans", "Noto Sans JP", sans-serif; background: #f2f3f5; }
    .box { background: #fff; padding: 36px 40px; border-radius: 8px; border: 1px solid #ddd; text-align: center; max-width: 360px; }
    h1 { margin: 0 0 8px; font-size: 22px; }
    p { color: #555; }
    a.btn { display: inline-block; margin-top: 16px; padding: 10px 18px; background: #fff; border: 1px solid #777;
            border-radius: 4px; color: #333; text-decoration: none; font-weight: bold; }
  </style>
  </head>
  <body>
  <div class="box">
    <h1>db</h1>
    <p>Googleアカウントでログインしてください。</p>
    <a class="btn" href="{{LOGIN_URL}}">Googleでログイン</a>
  </div>
  </body>
  </html>
  HTML

  PAGE = <<~'HTML'
  <!DOCTYPE html>
  <html lang="ja">
  <head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>db</title>
  <style>
    * { box-sizing: border-box; }
    [hidden] { display: none !important; }
    html, body { height: 100%; }
    body { margin: 0; display: flex; flex-direction: column; font-family: -apple-system, "Hiragino Sans", "Noto Sans JP", sans-serif; background: var(--m-page,#f2f3f5); color: #222; }
    button, input, select, textarea { font: inherit; }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, 'Noto Sans Mono CJK JP', monospace; }

    /* 右からスライドして出るメニュー */

    .layout { flex: 1; min-height: 0; display: flex; position: relative; }

    /* サイドバー（スキーマ／テーブルのツリー） */
    #sidebar { flex: none; width: 270px; background: var(--m-surface,#fff); border-right: 1px solid var(--m-line,#ddd); display: flex; flex-direction: column; min-height: 0; }
    body.side-closed #sidebar { display: none; }
    .side-head { padding: 10px; border-bottom: 1px solid var(--m-line,#eee); display: flex; gap: 6px; }
    .side-head input { flex: 1; min-width: 0; font-size: 14px; padding: 6px 9px; border: 1px solid #bbb; border-radius: 4px; }
    #tree { list-style: none; margin: 0; padding: 0; overflow-y: auto; flex: 1; }
    #tree ul { list-style: none; margin: 0; padding: 0; }
    #tree .row { display: flex; align-items: stretch; border-bottom: 1px solid #f0f0f0; }
    #tree .row:hover { background: var(--m-page,#f3f6fd); }
    #tree .row.active { background: var(--m-ac-bg,#e3ecff); font-weight: bold; }
    #tree .tog { flex: none; width: 26px; border: 0; background: transparent; color: #666; font-size: 11px; cursor: pointer; padding: 0; }
    #tree .nm { flex: 1; min-width: 0; text-align: left; border: 0; background: transparent; padding: 9px 10px 9px 4px; cursor: pointer; font-size: 14px; color: inherit; font-weight: inherit; }
    #tree .nm { display: flex; align-items: center; gap: 6px; }
    #tree .nm > span:not(.cnt), #tree .nm > .nmt { flex: 1; min-width: 0; }
    #tree .nm span { display: block; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    #tree .nm small { display: block; font-size: 11px; color: #888; font-weight: normal; }
    #tree ul .row { padding-left: 26px; }
    #tree ul .nm { padding-left: 10px; display: flex; justify-content: space-between; gap: 8px; align-items: baseline; }
    #tree .cnt { flex: none; font-size: 11px; color: #667; background: #eef0f4; border-radius: 9px; padding: 0 7px; font-weight: normal; }
    .empty { padding: 14px 12px; color: #888; font-size: 13px; }

    main { flex: 1; min-width: 0; overflow-y: auto; display: flex; flex-direction: column; }
    .crumbs { flex: none; display: flex; flex-wrap: wrap; align-items: center; gap: 2px 6px; padding: 8px 16px; background: var(--m-surface,#f7f8fa); border-bottom: 1px solid var(--m-line,#ddd); font-size: 13px; color: #555; position: sticky; top: 0; z-index: 5; }
    .crumbs button { border: 0; background: transparent; color: var(--m-ac-tx,#1a5fd1); cursor: pointer; padding: 0; text-decoration: underline; font-size: 13px; }
    .crumbs .cur { color: #222; font-weight: bold; }
    #content { padding: 18px 20px 40px; }
    h2.ttl { margin: 0 0 4px; font-size: 22px; line-height: 1.3; }
    .sub { color: #667; font-size: 13px; margin: 0 0 4px; }
    .desc { color: #444; white-space: pre-wrap; margin: 8px 0 14px; max-width: 760px; }

    .bar { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; margin: 12px 0; }
    .btn { font-size: 14px; padding: 5px 11px; border: 1px solid #bbb; border-radius: 4px; background: #fafafa; cursor: pointer; color: #222; text-decoration: none; display: inline-block; }
    .btn:hover { background: #eee; }
    .btn.primary { background: var(--m-ac,#2f6fed); color: #fff; border-color: var(--m-ac,#2f6fed); }
    .btn.primary:hover { background: var(--m-ac-dk,#2a62d1); }
    .btn.danger { color: #b3261e; border-color: #e0a8a4; }
    .btn.danger:hover { background: #fdeceb; }
    .btn.small { font-size: 12px; padding: 2px 7px; }
    .btn:disabled { opacity: .45; cursor: default; }
    .bar .grow { flex: 1; }
    .bar input[type=search] { font-size: 14px; padding: 5px 9px; border: 1px solid #bbb; border-radius: 4px; min-width: 200px; }
    .info { font-size: 13px; color: #555; }

    /* カード（ホーム・スキーマ画面） */
    .cards { display: grid; grid-template-columns: repeat(auto-fill, minmax(280px, 1fr)); gap: 12px; }
    .card { background: #fff; border: 1px solid #ddd; border-radius: 8px; padding: 14px 16px; }
    .card h3 { margin: 0; font-size: 16px; }
    .card h3 button { border: 0; background: transparent; padding: 0; font-size: inherit; font-weight: bold; color: var(--m-ac-tx,#1a5fd1); cursor: pointer; text-align: left; }
    .card h3 button:hover { text-decoration: underline; }
    .card .sub { margin-top: 2px; }
    .card p { margin: 8px 0 0; color: #444; font-size: 14px; white-space: pre-wrap; }
    .chips { display: flex; flex-wrap: wrap; gap: 5px; margin-top: 10px; }
    .chip { display: inline-block; font-size: 12px; background: var(--m-ac-bg,#eef3ff); color: var(--m-ac-tx,#1a4fb0); border-radius: 10px; padding: 1px 9px; border: 0; }
    button.chip { cursor: pointer; }
    button.chip:hover { background: var(--m-ac-bd,#dbe7ff); }

    /* 表 */
    .tablewrap { background: #fff; border: 1px solid #ddd; border-radius: 6px; overflow: auto; max-height: calc(100vh - 260px); min-height: 80px; }
    table.grid { border-collapse: collapse; width: 100%; font-size: 14px; }
    table.grid th, table.grid td { padding: 7px 12px; border-bottom: 1px solid #eee; text-align: left; vertical-align: top; white-space: nowrap; }
    table.grid th { position: sticky; top: 0; background: #f3f5f8; font-size: 12px; color: #444; cursor: pointer; user-select: none; border-bottom: 1px solid #ccd; z-index: 1; }
    table.grid th:hover { background: #e9edf4; }
    table.grid th small { color: #889; font-weight: normal; margin-left: 4px; }
    table.grid th .arrow { color: var(--m-ac,#2f6fed); margin-left: 3px; }
    table.grid tbody tr { cursor: pointer; }
    table.grid tbody tr:hover { background: var(--m-page,#f3f6fd); }
    table.grid td.t-number { text-align: right; font-variant-numeric: tabular-nums; }
    table.grid td.t-bool { text-align: center; color: #17743a; font-weight: bold; }
    table.grid td .clip { max-width: 360px; overflow: hidden; text-overflow: ellipsis; }
    table.grid td.meta { color: #889; font-size: 12px; }

    /* ダイアログ */
    dialog.dlg { border: 0; border-radius: 10px; padding: 0; width: min(720px, 94vw); max-height: 92vh; overflow: hidden; box-shadow: 0 10px 40px rgba(0,0,0,.3); color: #222; }
    dialog.dlg::backdrop { background: rgba(20,24,32,.45); }
    dialog.dlg form { display: flex; flex-direction: column; max-height: 92vh; margin: 0; }
    .dlg-h { padding: 12px 16px; font-weight: bold; border-bottom: 1px solid #e2e5ea; display: flex; justify-content: space-between; align-items: center; gap: 8px; }
    .dlg-h button { border: 0; background: transparent; font-size: 16px; cursor: pointer; color: #555; }
    .dlg-b { padding: 16px; overflow: auto; flex: 1; }
    .dlg-f { padding: 10px 16px; border-top: 1px solid #e2e5ea; display: flex; gap: 8px; justify-content: flex-end; flex-wrap: wrap; background: #fafbfc; }
    .dlg-f .left { margin-right: auto; display: flex; gap: 8px; }
    .dlg-err { color: #b3261e; font-size: 13px; margin: 0 0 10px; white-space: pre-wrap; }
    .dlg-err:empty { display: none; }
    .fld { margin-bottom: 14px; }
    .fld > label, .fld > .lab { display: block; font-size: 13px; font-weight: bold; margin-bottom: 4px; }
    .fld > label small, .fld > .lab small { font-weight: normal; color: #889; margin-left: 6px; }
    .fld .req { color: #b3261e; margin-left: 2px; }
    .fld input[type=text], .fld input[type=number], .fld input[type=date], .fld select, .fld textarea { width: 100%; padding: 7px 9px; border: 1px solid #bbb; border-radius: 4px; background: #fff; color: #222; }
    .fld textarea { min-height: 110px; resize: vertical; line-height: 1.6; }
    .fld input[readonly] { background: #f1f3f5; color: #666; }
    .fld .hint { font-size: 12px; color: #778; margin-top: 3px; white-space: pre-wrap; }
    .meta-line { font-size: 12px; color: #778; margin: 4px 0 0; }
    .fe-row { border: 1px solid #d9dde4; border-radius: 6px; padding: 8px; margin-bottom: 8px; background: #fafbfc; display: grid; grid-template-columns: 1fr 1fr 130px; gap: 6px; }
    .fe-row input[type=text], .fe-row select { width: 100%; padding: 5px 8px; border: 1px solid #bbb; border-radius: 4px; background: #fff; min-width: 0; }
    .fe-row input[readonly] { background: #eceff3; color: #666; }
    .fe-row .opts { grid-column: 1 / -1; }
    .fe-row .ops { grid-column: 1 / -1; display: flex; align-items: center; gap: 14px; flex-wrap: wrap; font-size: 13px; }
    .fe-row .ops label { display: inline-flex; align-items: center; gap: 4px; }
    .fe-row .ops .sp { flex: 1; }
    @media (max-width: 560px) { .fe-row { grid-template-columns: 1fr; } }
    /* CSVからテーブルを作る（列のマッピング） */
    dialog.dlg.wide { width: min(1000px, 96vw); }
    .cm-col .cm-head { grid-column: 1 / -1; display: flex; align-items: center; gap: 8px; font-size: 13px; min-width: 0; }
    .cm-col .cm-head label { display: inline-flex; align-items: center; gap: 5px; font-weight: bold; white-space: nowrap; }
    .cm-col .cm-head .cm-ex { color: #778; font-size: 12px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; min-width: 0; }
    .cm-col.off { opacity: .55; }
    .cm-col.off input, .cm-col.off select { pointer-events: none; }
    .cm-sum { margin: 10px 0; padding: 8px 10px; border-radius: 6px; font-size: 13px; background: #eef6ee; color: #1f5a2a; white-space: pre-wrap; }
    .cm-sum.bad { background: #fdeceb; color: #a1261e; }
    .cm-meta { display: grid; grid-template-columns: 1fr 1fr; gap: 0 12px; }
    @media (max-width: 560px) { .cm-meta { grid-template-columns: 1fr; } }
    table.grid td.cm-bad { background: #fdeceb; color: #a1261e; }


    @media (max-width: 720px) {
      #sidebar { position: absolute; z-index: 20; top: 0; bottom: 0; left: 0; width: min(300px, 86vw); box-shadow: 4px 0 14px rgba(0,0,0,.2); }
      #content { padding: 14px 12px 40px; }
      .tablewrap { max-height: none; }
    }
  </style>
  </head>
  <body>


  <div class="layout">
    <aside id="sidebar">
      <div class="side-head">
        <input id="filter" type="search" placeholder="名前・IDで絞り込み">
        <button id="addSchema" class="btn small" type="button" title="スキーマを作成">＋</button>
      </div>
      <ul id="tree"></ul>
    </aside>
    <main id="main">
      <div class="crumbs" id="crumbs"></div>
      <div id="content"></div>
    </main>
  </div>

  <script>
  (() => {
    'use strict';
    const ep = {{SCRIPT_JS}};     // index.cgi のパス（API の送信先）
    const INIT = {{INIT_JS}};     // URL で指定された場所 {s, o, id}
    const $ = id => document.getElementById(id);
    const TYPES = [['text', 'テキスト'], ['longtext', '長文'], ['number', '数値'], ['bool', '真偽'], ['date', '日付'], ['select', '選択肢']];
    const TYPE_NAME = Object.fromEntries(TYPES);
    const ID_HINT = '半角英数字・_・- （50文字まで）。あとから変更できません';
    const ROW_STEP = 200;

    // ---------- 小さな道具 ----------
    function h(tag, attrs, ...kids) {
      const e = document.createElement(tag);
      for (const [k, v] of Object.entries(attrs || {})) {
        if (v == null || v === false) continue;
        if (k === 'class') e.className = v;
        else if (k === 'value' || k === 'checked' || k === 'disabled' || k === 'readOnly') e[k] = v;
        else if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
        else e.setAttribute(k, v === true ? '' : v);
      }
      const add = k => {
        if (k == null || k === false) return;
        if (Array.isArray(k)) k.forEach(add);
        else e.appendChild(k instanceof Node ? k : document.createTextNode(String(k)));
      };
      kids.forEach(add);
      return e;
    }
    const b64 = s => {
      const bytes = new TextEncoder().encode(s);
      let bin = '';
      for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
      return btoa(bin);
    };
    function toast(text, err) { window.MetisaUI.toast(text, err); }   // 共通（lib/ui.rb）
    async function api(action, params, post) {
      const p = new URLSearchParams(Object.assign({ action }, params || {}));
      const res = post
        ? await fetch(ep, { method: 'POST', body: p, credentials: 'same-origin' })
        : await fetch(ep + '?' + p.toString(), { credentials: 'same-origin' });
      if (res.status === 401) { location.reload(); throw new Error('ログインが必要です'); }
      let data;
      try { data = await res.json(); } catch (e) { throw new Error('サーバーの応答が不正です (' + res.status + ')'); }
      if (!data.ok) throw new Error(data.error || 'エラーが発生しました');
      return data;
    }
    const post = (action, params, payload) =>
      api(action, Object.assign({}, params, payload ? { json64: b64(JSON.stringify(payload)) } : {}), true);

    // ---------- 状態 ----------
    let tree = [];                       // [{id,title,description,objects:[{id,title,count,fields}]}]
    let cur = { s: '', o: '', id: '' };  // いま開いている場所
    let coll = null;                     // 読み込み済みのテーブル {schema, objects, items}
    let view = { q: '', sort: '', dir: 1, limit: ROW_STEP };
    // 開いているスキーマは、次に開いたときも開いたまま（Feedのフォルダと同じ）
    const EXP_KEY = 'db_expanded';
    const expanded = new Set();
    try { for (const x of JSON.parse(localStorage.getItem(EXP_KEY) || '[]')) expanded.add(x); } catch (_) {}
    const saveExpanded = () => { try { localStorage.setItem(EXP_KEY, JSON.stringify([...expanded])); } catch (_) {} };
    // サイドバー上部の「絞り込み（✕）＋⋯メニュー」は、全アプリ共通の部品（lib/ui.rb の MetisaUI.sideTools）
    const sideTools = MetisaUI.sideTools({
      input: $('filter'), menuTitle: 'メニュー（並び順・開閉）',
      sort: { key: 'db_sort', def: 'id', modes: [['id', 'ID順', 'スキーマ・テーブルのID順'], ['title', 'タイトル順', 'タイトルの五十音・ABC順']] },
      onSort: () => renderSide(),
      items: [
        { label: 'すべて開く', title: 'すべてのスキーマのテーブルを表示', run: () => { tree.forEach(sc => expanded.add(sc.id)); saveExpanded(); renderSide(); } },
        { label: 'すべて閉じる', title: 'テーブルの表示をたたむ（選択中のスキーマは開いたまま）', run: () => { expanded.clear(); saveExpanded(); renderSide(); } },
        'sep', 'sort'
      ]
    });
    const sideCmp = (a, b) => (sideTools.getSort() === 'title' ? a.title.localeCompare(b.title, 'ja', { numeric: true }) : a.id.localeCompare(b.id));

    const schemaOf = s => tree.find(x => x.id === s);
    const objOf = (s, o) => (schemaOf(s) || { objects: [] }).objects.find(x => x.id === o);

    function urlFor(t) {
      const q = new URLSearchParams();
      if (t.s) { q.set('s', t.s); if (t.o) { q.set('o', t.o); if (t.id) q.set('id', t.id); } }
      const s = q.toString();
      return ep + (s ? '?' + s : '');
    }
    function syncUrl(mode) { window.MetisaUI.navigate(urlFor(cur), mode); }
    function closeDialogs() { document.querySelectorAll('dialog[open]').forEach(d => d.close()); }

    async function go(s, o, id, mode) {
      closeDialogs();
      cur = { s: s || '', o: s && o ? o : '', id: s && o && id ? id : '' };
      if (mode !== 'none') syncUrl(mode || 'push');
      await show();
    }

    async function loadTree() {
      tree = (await api('tree')).schemas;
    }

    // ---------- サイドバー ----------
    function renderSide() {
      const ul = $('tree');
      ul.textContent = '';
      const q = $('filter').value.trim().toLowerCase();
      const hit = x => (x.title + ' ' + x.id).toLowerCase().includes(q);
      let n = 0;
      for (const sc of tree.slice().sort(sideCmp)) {
        const sHit = !q || hit(sc);
        const objs = sc.objects.filter(o => sHit || hit(o)).sort(sideCmp);
        if (!sHit && !objs.length) continue;
        n++;
        const open = !!q || expanded.has(sc.id) || cur.s === sc.id;
        const li = h('li', null,
          h('div', { class: 'row' + (cur.s === sc.id && !cur.o ? ' active' : '') },
            h('button', { class: 'tog', type: 'button', title: open ? '閉じる' : '開く', onclick: () => {
              if (expanded.has(sc.id)) expanded.delete(sc.id); else expanded.add(sc.id);   // 開いているスキーマは、常に展開表示
              saveExpanded(); renderSide();
            } }, open ? '▾' : '▸'),
            h('button', { class: 'nm', type: 'button', onclick: () => { expanded.add(sc.id); saveExpanded(); go(sc.id, '', ''); closeSideOnNarrow(); } },
              h('span', { class: 'nmt' }, h('span', null, sc.title), sc.title !== sc.id ? h('small', { class: 'mono' }, sc.id) : null),
              h('span', { class: 'cnt', title: `テーブル ${sc.objects.length} 個・要素 ${sc.objects.reduce((a, o) => a + o.count, 0)} 件` }, sc.objects.reduce((a, o) => a + o.count, 0)))));
        if (open && objs.length) {
          li.appendChild(h('ul', null, objs.map(o => h('li', null,
            h('div', { class: 'row' + (cur.s === sc.id && cur.o === o.id ? ' active' : '') },
              h('button', { class: 'nm', type: 'button', onclick: () => { go(sc.id, o.id, ''); closeSideOnNarrow(); } },
                h('span', null, o.title), h('span', { class: 'cnt' }, o.count)))))));
        }
        ul.appendChild(li);
      }
      if (!n) ul.appendChild(h('li', { class: 'empty' }, q ? '見つかりません' : 'スキーマがありません。「＋」で作成します。'));
    }
    function closeSideOnNarrow() { if (window.innerWidth <= 720) document.body.classList.add('side-closed'); }

    function renderCrumbs() {
      const c = $('crumbs');
      c.textContent = '';
      const parts = [];
      const sc = schemaOf(cur.s), ob = objOf(cur.s, cur.o);
      parts.push(cur.s ? h('button', { type: 'button', onclick: () => go('', '', '') }, 'トップ') : h('span', { class: 'cur' }, 'トップ'));
      if (sc) parts.push(cur.o ? h('button', { type: 'button', onclick: () => go(cur.s, '', '') }, sc.title) : h('span', { class: 'cur' }, sc.title));
      if (sc && ob) parts.push(h('span', { class: 'cur' }, ob.title));
      parts.forEach((p, i) => { if (i) c.appendChild(document.createTextNode('›')); c.appendChild(p); });
    }

    // ---------- 画面の切り替え ----------
    async function show() {
      const before = urlFor(cur);
      if (cur.s && !schemaOf(cur.s)) cur = { s: '', o: '', id: '' };
      else if (cur.o && !objOf(cur.s, cur.o)) cur = { s: cur.s, o: '', id: '' };
      if (urlFor(cur) !== before) syncUrl('replace');   // 存在しない場所が指定されたときは、URLも直す
      renderSide();
      renderCrumbs();
      document.title = (cur.o ? objOf(cur.s, cur.o).title + ' - ' : cur.s ? schemaOf(cur.s).title + ' - ' : '') + 'db';
      if (!cur.s) return renderHome();
      if (!cur.o) return renderSchema();
      return renderObjects();
    }
    const setContent = (...nodes) => { const c = $('content'); c.textContent = ''; nodes.forEach(n => { if (n) c.appendChild(n); }); $('main').scrollTop = 0; };

    function descBlock(t) { return t ? h('div', { class: 'desc' }, t) : null; }

    // トップ：スキーマの一覧
    function renderHome() {
      setContent(
        h('h2', { class: 'ttl' }, 'スキーマ'),
        h('p', { class: 'sub' }, 'スキーマ ＞ テーブル ＞ オブジェクト（要素をキーで持つ）の順に、データを整理します。'),
        h('div', { class: 'bar' }, h('button', { class: 'btn primary', type: 'button', onclick: () => schemaDialog(null) }, '＋ スキーマを作成'),
          h('button', { class: 'btn', type: 'button', onclick: () => sqlDialog('') }, 'SQL')),
        tree.length ? h('div', { class: 'cards' }, tree.map(sc => h('div', { class: 'card' },
          h('h3', null, h('button', { type: 'button', onclick: () => go(sc.id, '', '') }, sc.title)),
          h('div', { class: 'sub mono' }, sc.id),
          sc.description ? h('p', null, sc.description) : null,
          h('div', { class: 'chips' }, sc.objects.length
            ? sc.objects.map(o => h('button', { class: 'chip', type: 'button', onclick: () => go(sc.id, o.id, '') }, `${o.title}（${o.count}）`))
            : h('span', { class: 'sub' }, 'テーブルはまだありません'))))) : h('div', { class: 'empty' }, 'スキーマがまだありません。'),
        tree.length ? h('h3', { class: 'ttl', style: 'margin-top:24px' }, '最近の更新') : null,
        tree.length ? recentHost : null
      );
      if (tree.length) loadRecent(recentHost);
    }
    const recentHost = h('div', { id: 'recent' });
    async function loadRecent(host) {
      try {
        const j = await api('recent');
        if (!host.isConnected) return;
        window.MetisaUI.recentList(host, j.items.map(x => ({ key: x.id, time: x.updated, title: x.label || x.id,
          sub: `${x.schema} › ${x.table}` + (x.updated_by ? ` ・ ${x.updated_by}` : ''), s: x.s, o: x.o, id: x.id })),
          { empty: 'まだ要素がありません', onOpen: r => go(r.s, r.o, r.id) });
      } catch (e) { host.textContent = '最近の更新を取得できませんでした：' + e.message; }
    }

    // スキーマ：テーブルの一覧
    function renderSchema() {
      const sc = schemaOf(cur.s);
      setContent(
        h('h2', { class: 'ttl' }, sc.title),
        h('div', { class: 'sub mono' }, sc.id),
        descBlock(sc.description),
        h('div', { class: 'bar' },
          h('button', { class: 'btn primary', type: 'button', onclick: () => objectsDialog(sc.id, null) }, '＋ テーブルを作成'),
          h('button', { class: 'btn', type: 'button', onclick: () => csvTableDialog(sc.id), title: 'CSVの列から要素の定義を推測して、テーブルを作る' }, 'CSVからテーブルを作成'),
          h('button', { class: 'btn', type: 'button', onclick: () => schemaDialog(sc) }, 'スキーマを編集'),
          h('span', { class: 'grow' }),
          h('button', { class: 'btn danger', type: 'button', onclick: () => deleteSchema(sc) }, 'スキーマを削除')),
        sc.objects.length ? h('div', { class: 'cards' }, sc.objects.map(o => h('div', { class: 'card' },
          h('h3', null, h('button', { type: 'button', onclick: () => go(sc.id, o.id, '') }, o.title)),
          h('div', { class: 'sub mono' }, o.id),
          o.description ? h('p', null, o.description) : null,
          h('div', { class: 'chips' }, h('span', { class: 'chip' }, `${o.count} 件`), h('span', { class: 'chip' }, `要素 ${o.fields} 個`)))))
          : h('div', { class: 'empty' }, 'テーブルがまだありません。「＋ テーブルを作成」から、要素（キー）を定義します。')
      );
    }

    // テーブル：オブジェクトの表
    async function renderObjects() {
      const s = cur.s, o = cur.o, wantId = cur.id;
      setContent(h('div', { class: 'empty' }, '読み込み中…'));
      try {
        const d = await api('items', { s, o });
        if (cur.s !== s || cur.o !== o) return;   // 読み込み中に別の場所へ移った
        coll = d;
      } catch (e) { setContent(h('div', { class: 'dlg-err' }, e.message)); return; }
      view.q = ''; view.sort = ''; view.dir = 1; view.limit = ROW_STEP;
      drawObjects();
      if (wantId) {
        const it = coll.items.find(x => x.id === wantId);
        if (it) itemDialog(it); else { cur.id = ''; syncUrl('replace'); toast('指定のオブジェクトが見つかりません', true); }
      }
    }

    function cmpVal(a, b) {
      return typeof a === 'number' && typeof b === 'number' ? a - b : String(a).localeCompare(String(b), 'ja', { numeric: true });
    }
    const cellText = v => v == null ? '' : v === true ? '✓' : v === false ? '' : String(v);

    function drawObjects() {
      const { objects: ob, items } = coll;
      const fields = ob.fields;
      const q = view.q.trim().toLowerCase();
      let rows = q ? items.filter(it => (it.id + ' ' + fields.map(f => cellText(it.elements[f.key])).join(' ')).toLowerCase().includes(q)) : items.slice();
      if (view.sort) {
        const get = it => view.sort === '__updated' ? it.updated : it.elements[view.sort];
        rows.sort((a, b) => {
          const x = get(a), y = get(b);
          if (x == null && y == null) return 0;
          if (x == null) return 1;        // 空は、昇順でも降順でも最後
          if (y == null) return -1;
          return cmpVal(x, y) * view.dir;
        });
      }
      const shown = rows.slice(0, view.limit);
      const th = (key, label, sub) => h('th', { onclick: () => {
        if (view.sort === key) view.dir = -view.dir; else { view.sort = key; view.dir = 1; }
        drawObjects();
      } }, label, sub ? h('small', { class: 'mono' }, sub) : null, view.sort === key ? h('span', { class: 'arrow' }, view.dir > 0 ? '▲' : '▼') : null);

      const table = fields.length ? h('table', { class: 'grid' },
        h('thead', null, h('tr', null, fields.map(f => th(f.key, f.label, f.label !== f.key ? f.key : '')), th('__updated', '更新'))),
        h('tbody', null, shown.map(it => h('tr', { onclick: () => itemDialog(it) },
          fields.map(f => {
            const v = it.elements[f.key];
            const td = h('td', { class: 't-' + f.type });
            if (v != null && v !== '') {
              if (f.type === 'select') td.appendChild(h('span', { class: 'chip' }, String(v)));
              else td.appendChild(h('div', { class: 'clip' }, cellText(v).replace(/\s*\n\s*/g, ' ')));
            }
            return td;
          }),
          h('td', { class: 'meta' }, it.updated.slice(0, 16)))))) : null;

      const ctl = h('div', null,
        h('h2', { class: 'ttl' }, ob.title),
        h('div', { class: 'sub mono' }, `${cur.s} / ${ob.id}`),
        descBlock(ob.description),
        h('div', { class: 'bar' },
          h('button', { class: 'btn primary', type: 'button', disabled: !fields.length, onclick: () => itemDialog(null) }, '＋ オブジェクトを追加'),
          h('button', { class: 'btn', type: 'button', onclick: () => objectsDialog(cur.s, ob) }, '要素の定義'),
          h('a', { class: 'btn', href: `${ep}?action=export&s=${encodeURIComponent(cur.s)}&o=${encodeURIComponent(ob.id)}&format=csv` }, 'CSV'),
          h('a', { class: 'btn', href: `${ep}?action=export&s=${encodeURIComponent(cur.s)}&o=${encodeURIComponent(ob.id)}&format=json` }, 'JSON'),
          h('button', { class: 'btn', type: 'button', disabled: !fields.length, onclick: () => importDialog() }, 'インポート'),
          h('button', { class: 'btn', type: 'button', onclick: () => sqlDialog(`SELECT * FROM ${cur.s}.${ob.id}\nLIMIT 50`) }, 'SQL'),
          h('span', { class: 'grow' }),
          h('button', { class: 'btn danger', type: 'button', onclick: () => deleteObjects(ob) }, 'テーブルを削除')),
        h('div', { class: 'bar' },
          h('input', { type: 'search', id: 'q', placeholder: '絞り込み', value: view.q, oninput: e => {
            view.q = e.target.value; view.limit = ROW_STEP;
            const pos = e.target.selectionStart;
            drawObjects();
            const el = $('q'); el.focus(); el.setSelectionRange(pos, pos);
          } }),
          h('span', { class: 'info' }, `${rows.length}${rows.length !== items.length ? ' / ' + items.length : ''} 件`)));
      const body = !fields.length
        ? h('div', { class: 'empty' }, '要素がまだ定義されていません。「要素の定義」からキーを追加してください。')
        : !items.length ? h('div', { class: 'empty' }, 'オブジェクトがまだありません。')
        : rows.length ? h('div', { class: 'tablewrap' }, table) : h('div', { class: 'empty' }, '該当するオブジェクトがありません。');
      const more = rows.length > shown.length
        ? h('div', { class: 'bar' }, h('button', { class: 'btn', type: 'button', onclick: () => { view.limit += ROW_STEP; drawObjects(); } }, `さらに表示（残り ${rows.length - shown.length} 件）`)) : null;
      const keepScroll = $('main').scrollTop;
      setContent(ctl, body, more);
      $('main').scrollTop = keepScroll;
    }

    // ---------- ダイアログ共通 ----------
    // build(body) で本文を作り、buttons に下部のボタンを渡す。submit は Enter / 主ボタンで呼ばれる
    function dialog({ title, body, left, buttons, onSubmit, onClose }) {
      const err = h('div', { class: 'dlg-err', role: 'alert' });
      const dlg = h('dialog', { class: 'dlg' });
      const form = h('form', { novalidate: true, onsubmit: async e => {
        e.preventDefault();
        if (!onSubmit) return;
        err.textContent = '';
        const btns = form.querySelectorAll('button');
        btns.forEach(b => { b.disabled = true; });
        try { await onSubmit(); } catch (ex) { err.textContent = ex.message; }
        btns.forEach(b => { b.disabled = false; });
      } },
        h('div', { class: 'dlg-h' }, h('span', null, title), h('button', { type: 'button', 'aria-label': '閉じる', onclick: () => dlg.close() }, '✕')),
        h('div', { class: 'dlg-b' }, err, body),
        h('div', { class: 'dlg-f' }, left ? h('div', { class: 'left' }, left) : null,
          h('button', { class: 'btn', type: 'button', onclick: () => dlg.close() }, '閉じる'), buttons));
      dlg.appendChild(form);
      dlg.addEventListener('close', () => { dlg.remove(); if (onClose) onClose(); });
      document.body.appendChild(dlg);
      dlg.showModal();
      return { dlg, err };
    }
    const field = (label, input, hint, opts) => h('div', { class: 'fld' },
      h('label', null, label, opts && opts.required ? h('span', { class: 'req' }, '*') : null, opts && opts.sub ? h('small', { class: 'mono' }, opts.sub) : null),
      input, hint ? h('div', { class: 'hint' }, hint) : null);

    // ---------- スキーマの作成・編集・削除 ----------
    function schemaDialog(sc) {
      const id = h('input', { type: 'text', class: 'mono', value: sc ? sc.id : '', readOnly: !!sc, maxlength: 50, autocomplete: 'off', spellcheck: 'false' });
      const title = h('input', { type: 'text', value: sc ? sc.title : '', maxlength: 100 });
      const desc = h('textarea', { maxlength: 500 }, sc ? sc.description : '');
      const { dlg } = dialog({
        title: sc ? 'スキーマを編集' : 'スキーマを作成',
        body: [field('ID', id, sc ? null : ID_HINT, { required: !sc }), field('タイトル', title, '省略するとIDを表示します'), field('説明', desc)],
        buttons: h('button', { class: 'btn primary', type: 'submit' }, sc ? '保存' : '作成'),
        onSubmit: async () => {
          const r = await post('schema_save', { id: id.value.trim(), create: sc ? '' : '1', title: title.value, description: desc.value });
          await loadTree();
          expanded.add(r.id);
          dlg.close();
          toast('保存しました');
          await go(r.id, '', '');
        }
      });
      (sc ? title : id).focus();
    }
    async function deleteSchema(sc) {
      const n = sc.objects.reduce((a, o) => a + o.count, 0);
      if (!confirm(`スキーマ「${sc.title}」を削除します。\nテーブル ${sc.objects.length} 個・オブジェクト ${n} 件も、すべて一覧から消えます（ファイルは data/.trash に残ります）。\nよろしいですか？`)) return;
      try { await post('schema_delete', { id: sc.id }); await loadTree(); toast('削除しました'); await go('', '', ''); }
      catch (e) { toast(e.message, true); }
    }

    // ---------- テーブルの作成・編集（要素の定義） ----------
    function objectsDialog(s, ob) {
      const editing = !!ob;
      const id = h('input', { type: 'text', class: 'mono', value: ob ? ob.id : '', readOnly: editing, maxlength: 50, autocomplete: 'off', spellcheck: 'false' });
      const title = h('input', { type: 'text', value: ob ? ob.title : '', maxlength: 100 });
      const desc = h('textarea', { maxlength: 500, style: 'min-height:60px' }, ob ? ob.description : '');
      // 編集中の定義。locked = すでに保存済みのキー（キーは変更できない）
      const defs = (editing ? coll.objects.fields : []).map(f => Object.assign({}, f, { locked: true, options: (f.options || []).slice() }));
      if (!editing) defs.push({ key: '', label: '', type: 'text', required: false, unique: false, options: [] });
      const list = h('div');
      const draw = () => {
        list.textContent = '';
        defs.forEach((f, i) => {
          const key = h('input', { type: 'text', class: 'mono', placeholder: 'キー（例: name）', value: f.key, readOnly: !!f.locked, maxlength: 50, autocomplete: 'off', spellcheck: 'false', oninput: e => { f.key = e.target.value; } });
          const label = h('input', { type: 'text', placeholder: '表示名（例: 名前）', value: f.label, maxlength: 50, oninput: e => { f.label = e.target.value; } });
          const type = h('select', { onchange: e => { f.type = e.target.value; if (f.type === 'bool') f.required = false; if (f.type === 'bool' || f.type === 'longtext') f.unique = false; draw(); } },
            TYPES.map(([v, t]) => h('option', { value: v, selected: f.type === v }, t)));
          const opts = f.type === 'select' ? h('div', { class: 'opts' },
            h('input', { type: 'text', placeholder: '選択肢をカンマ（,）で区切って入力（例: 正社員,契約社員,派遣）', value: f.options.join(','), oninput: e => { f.options = e.target.value.split(/[,、]/).map(x => x.trim()).filter(Boolean); } })) : null;
          const ops = h('div', { class: 'ops' },
            f.type !== 'bool' ? h('label', null, h('input', { type: 'checkbox', checked: !!f.required, onchange: e => { f.required = e.target.checked; } }), '必須') : null,
            f.type !== 'bool' && f.type !== 'longtext' ? h('label', null, h('input', { type: 'checkbox', checked: !!f.unique, onchange: e => { f.unique = e.target.checked; } }), '重複不可') : null,
            h('span', { class: 'sp' }),
            h('button', { class: 'btn small', type: 'button', disabled: i === 0, title: '上へ', onclick: () => { [defs[i - 1], defs[i]] = [defs[i], defs[i - 1]]; draw(); } }, '↑'),
            h('button', { class: 'btn small', type: 'button', disabled: i === defs.length - 1, title: '下へ', onclick: () => { [defs[i + 1], defs[i]] = [defs[i], defs[i + 1]]; draw(); } }, '↓'),
            h('button', { class: 'btn small danger', type: 'button', onclick: () => {
              if (f.locked && !confirm(`要素「${f.key}」の定義を削除します。\nすでに入力された値は、次にそのオブジェクトを保存するときに消えます。よろしいですか？`)) return;
              defs.splice(i, 1); draw();
            } }, '削除'));
          list.appendChild(h('div', { class: 'fe-row' }, key, label, type, opts, ops));
        });
        if (!defs.length) list.appendChild(h('div', { class: 'empty' }, '要素がありません'));
      };
      draw();
      const { dlg } = dialog({
        title: editing ? 'テーブルの定義を編集' : 'テーブルを作成',
        body: [field('ID', id, editing ? null : ID_HINT, { required: !editing }), field('タイトル', title, '省略するとIDを表示します'), field('説明', desc),
          h('div', { class: 'fld' }, h('div', { class: 'lab' }, '要素の定義', h('small', null, 'キーでオブジェクトの値を識別します。キーは保存後に変更できません')), list,
            h('button', { class: 'btn', type: 'button', onclick: () => { defs.push({ key: '', label: '', type: 'text', required: false, unique: false, options: [] }); draw(); list.lastElementChild.querySelector('input').focus(); } }, '＋ 要素を追加'))],
        buttons: h('button', { class: 'btn primary', type: 'submit' }, editing ? '保存' : '作成'),
        onSubmit: async () => {
          const fields = defs.map(f => ({ key: f.key.trim(), label: f.label, type: f.type, required: !!f.required, unique: !!f.unique, options: f.options }));
          const r = await post('objects_save', { s, id: id.value.trim(), create: editing ? '' : '1' }, { title: title.value, description: desc.value, fields });
          await loadTree();
          expanded.add(s);
          dlg.close();
          toast('保存しました');
          await go(s, r.id, '');
        }
      });
      (editing ? title : id).focus();
    }
    async function deleteObjects(ob) {
      if (!confirm(`テーブル「${ob.title}」を削除します。\nオブジェクト ${coll.items.length} 件も、すべて一覧から消えます（ファイルは data/.trash に残ります）。\nよろしいですか？`)) return;
      try { await post('objects_delete', { s: cur.s, id: ob.id }); await loadTree(); toast('削除しました'); await go(cur.s, '', ''); }
      catch (e) { toast(e.message, true); }
    }

    // ---------- オブジェクトの追加・編集・削除 ----------
    // it が null なら新規。prefill があれば、その値を初期値にする（複製用）
    function itemDialog(it, prefill) {
      const fields = coll.objects.fields;
      const vals = it ? it.elements : (prefill || {});
      const inputs = {};
      const body = fields.map(f => {
        const v = vals[f.key];
        let input;
        if (f.type === 'longtext') input = h('textarea', null, v == null ? '' : String(v));
        else if (f.type === 'bool') input = h('input', { type: 'checkbox', checked: v === true });
        else if (f.type === 'select') {
          const opts = f.options.slice();
          if (v != null && !opts.includes(v)) opts.push(String(v));   // 定義から消えた値も、そのまま見せる
          input = h('select', null, h('option', { value: '' }, ''), opts.map(x => h('option', { value: x, selected: v === x }, x)));
        } else input = h('input', { type: f.type === 'number' ? 'number' : f.type === 'date' ? 'date' : 'text', step: f.type === 'number' ? 'any' : null, value: v == null ? '' : String(v) });
        inputs[f.key] = input;
        const wrap = f.type === 'bool' ? h('label', { style: 'display:inline-flex;gap:6px;align-items:center;font-weight:normal' }, input, 'はい') : input;
        return field(f.label, wrap, null, { required: f.required, sub: f.label !== f.key ? f.key : '' });
      });
      const collect = () => {
        const o = {};
        fields.forEach(f => { o[f.key] = f.type === 'bool' ? inputs[f.key].checked : inputs[f.key].value; });
        return o;
      };
      const { dlg } = dialog({
        title: it ? 'オブジェクトを編集' : prefill ? 'オブジェクトを追加（複製）' : 'オブジェクトを追加',
        body: [body, it ? h('div', { class: 'meta-line mono' }, `ID: ${it.id}`) : null,
          it ? h('div', { class: 'meta-line' }, `作成: ${it.created} ${it.created_by}　／　更新: ${it.updated} ${it.updated_by}（${it.rev}版）`) : null],
        left: it ? [
          h('button', { class: 'btn danger', type: 'button', onclick: async () => {
            if (!confirm('このオブジェクトを削除します。よろしいですか？')) return;
            try { await post('item_delete', { s: cur.s, o: cur.o, id: it.id }); dlg.close(); toast('削除しました'); await afterItemChange(); }
            catch (e) { toast(e.message, true); }
          } }, '削除'),
          h('button', { class: 'btn', type: 'button', onclick: () => { dlg.close(); itemDialog(null, it.elements); } }, '複製')] : null,
        buttons: h('button', { class: 'btn primary', type: 'submit' }, it ? '保存' : '追加'),
        onSubmit: async () => {
          await post('item_save', { s: cur.s, o: cur.o, id: it ? it.id : '', rev: it ? it.rev : '' }, { elements: collect() });
          dlg.close();
          toast('保存しました');
          await afterItemChange();
        },
        onClose: () => { if (it && cur.id === it.id) { cur.id = ''; syncUrl('replace'); } }
      });
      if (it) { cur.id = it.id; syncUrl('replace'); }
      const firstInput = Object.values(inputs)[0];
      if (firstInput && !it) firstInput.focus();
    }
    // ---------- インポート（CSV / JSON） ----------
    // CSV（カンマ区切り。タブ区切りも可）を、行と列の配列にする。"…" の中のカンマ・改行・"" に対応
    function parseCsv(text) {
      text = text.replace(/^﻿/, '');
      const first = text.split(/\r?\n/, 1)[0];
      const sep = first.includes('\t') && !first.includes(',') ? '\t' : ',';
      const rows = [];
      let row = [], cell = '', q = false, any = false;
      for (let i = 0; i < text.length; i++) {
        const c = text[i];
        if (q) {
          if (c === '"') { if (text[i + 1] === '"') { cell += '"'; i++; } else q = false; }
          else cell += c;
        } else if (c === '"' && cell === '') { q = true; any = true; }
        else if (c === sep) { row.push(cell); cell = ''; any = true; }
        else if (c === '\n' || c === '\r') {
          if (c === '\r' && text[i + 1] === '\n') i++;
          row.push(cell); cell = '';
          if (any || row.length > 1 || row[0] !== '') rows.push(row);
          row = []; any = false;
        } else { cell += c; any = true; }
      }
      if (any || cell !== '' || row.length) { row.push(cell); rows.push(row); }
      return rows;
    }
    const TRUE_WORDS = ['true', '1', 'on', 'yes', 'y', 'はい', '✓', '○', '〇'];

    // 入力文字列を {rows:[{id, elements}], used:[列名], ignored:[列名]} にする
    function parseImport(text, fields) {
      const byName = new Map();
      fields.forEach(f => { byName.set(f.key, f); if (!byName.has(f.label)) byName.set(f.label, f); });
      const used = new Set(), ignored = new Set();
      const conv = (f, v) => f.type === 'bool' ? (typeof v === 'boolean' ? v : TRUE_WORDS.includes(String(v).trim().toLowerCase())) : v;
      const put = (els, name, v) => {
        const f = byName.get(name);
        if (!f) { if (!['id', 'created', 'updated'].includes(name)) ignored.add(name); return; }
        used.add(f.key);
        if (v == null || v === '') { if (f.type === 'bool') els[f.key] = false; return; }
        els[f.key] = conv(f, v);
      };
      const t = text.replace(/^﻿/, '').trim();
      if (!t) throw new Error('データが空です');
      const rows = [];
      if (t[0] === '[' || t[0] === '{') {
        let j;
        try { j = JSON.parse(t); } catch (e) { throw new Error('JSONとして読み込めません：' + e.message); }
        const list = Array.isArray(j) ? j : Array.isArray(j.items) ? j.items : null;
        if (!list) throw new Error('JSONは、配列（またはエクスポートしたJSON）にしてください');
        list.forEach((r, i) => {
          if (!r || typeof r !== 'object' || Array.isArray(r)) throw new Error(`${i + 1}件目がオブジェクトではありません`);
          const src = r.elements && typeof r.elements === 'object' ? r.elements : r;
          const els = {};
          Object.keys(src).forEach(k => put(els, k, src[k]));
          rows.push({ id: typeof r.id === 'string' ? r.id : '', elements: els });
        });
      } else {
        const table = parseCsv(t);
        const head = table[0].map(x => x.trim());
        if (head.length < 1 || table.length < 2) throw new Error('1行目に列名、2行目以降にデータが必要です');
        for (let r = 1; r < table.length; r++) {
          const els = {};
          let id = '';
          head.forEach((name, c) => {
            let v = table[r][c];
            if (v == null) v = '';
            if (/^'[=+\-@\t\r]/.test(v)) v = v.slice(1);    // エクスポート時に付けた ' を戻す
            if (name === 'id') id = v.trim(); else put(els, name, v);
          });
          rows.push({ id, elements: els });
        }
      }
      return { rows, used: [...used], ignored: [...ignored] };
    }

    function importDialog() {
      const fields = coll.objects.fields;
      const known = new Set(coll.items.map(x => x.id));
      const file = h('input', { type: 'file', accept: '.csv,.tsv,.json,.txt,text/csv,application/json' });
      const area = h('textarea', { placeholder: 'ここに貼り付け、またはファイルを選択', style: 'min-height:160px', class: 'mono', spellcheck: 'false' });
      const preview = h('div', { class: 'hint', style: 'margin-top:8px;white-space:pre-wrap' });
      let parsed = null;
      const check = () => {
        parsed = null; preview.textContent = '';
        if (!area.value.trim()) return;
        try {
          const p = parseImport(area.value, fields);
          parsed = p;
          const upd = p.rows.filter(r => known.has(r.id)).length;
          preview.textContent = `${p.rows.length} 件を読み込みました（新規 ${p.rows.length - upd} 件・更新 ${upd} 件）。\n取り込む列: ${p.used.join(', ') || 'なし'}` +
            (p.ignored.length ? `\n無視する列（定義にないキー）: ${p.ignored.join(', ')}` : '');
          preview.style.color = p.used.length ? '' : '#b3261e';
          if (!p.used.length) preview.textContent += '\n定義済みの要素と一致する列がありません。1行目の列名を、キーまたは表示名に合わせてください。';
        } catch (e) { preview.textContent = e.message; preview.style.color = '#b3261e'; }
      };
      area.addEventListener('input', () => { preview.style.color = ''; check(); });
      file.addEventListener('change', async () => {
        const f = file.files[0];
        if (!f) return;
        if (f.size > 8_000_000) { preview.textContent = 'ファイルが大きすぎます（8MBまで）'; preview.style.color = '#b3261e'; return; }
        area.value = await f.text();
        check();
      });
      const { dlg } = dialog({
        title: 'インポート（CSV / JSON）',
        body: [
          h('div', { class: 'fld' }, h('div', { class: 'lab' }, 'ファイル'), file),
          h('div', { class: 'fld' }, h('div', { class: 'lab' }, 'またはデータを貼り付け'), area, preview,
            h('div', { class: 'hint' }, '・CSV は1行目に列名（要素のキー、または表示名）を書きます。エクスポートしたCSV/JSONをそのまま取り込めます。\n' +
              '・id 列が既存のオブジェクトと一致する行は更新、それ以外は新規追加です（IDは自動採番）。\n' +
              '・1件でも誤りがあれば、何も取り込みません。')),
        ],
        buttons: h('button', { class: 'btn primary', type: 'submit' }, '取り込む'),
        onSubmit: async () => {
          if (!parsed || !parsed.rows.length) throw new Error('取り込むデータがありません');
          if (!parsed.used.length) throw new Error('取り込める列がありません');
          const r = await post('items_import', { s: cur.s, o: cur.o }, { rows: parsed.rows });
          dlg.close();
          toast(`取り込みました（新規 ${r.created} 件・更新 ${r.updated} 件）`);
          await afterItemChange();
        }
      });
    }


    // ---------- CSVからテーブルを作る（列の定義を推測 → マッピングを直してから取り込む） ----------
    const CM_TRUE = ['true', '1', 'on', 'yes', 'y', 'はい', '有', '有り', 'あり', '✓', '○', '〇'];
    const CM_FALSE = ['false', '0', 'off', 'no', 'n', 'いいえ', '無', '無し', 'なし', '×', '✕'];
    const CM_NUM = /^[+-]?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?$/;
    const cmNorm = v => String(v == null ? '' : v).normalize('NFKC').trim();
    function cmNum(v) {   // 数値にできれば数値、できなければ null。先頭が 0 の並び（郵便番号・電話番号など）や桁の多い数は、数値にしない
      let t = cmNorm(v);
      if (/^[+-]?\d{1,3}(,\d{3})+(\.\d+)?$/.test(t)) t = t.replace(/,/g, '');
      if (!CM_NUM.test(t) || /^[+-]?0\d/.test(t) || t.replace(/\D/g, '').length > 15) return null;
      const n = Number(t);
      return Number.isFinite(n) && Math.abs(n) <= 9007199254740991 ? n : null;
    }
    function cmDate(v) {   // 2026-12-01 / 2026/12/1 / 2026.12.1 / 2026年12月1日 → YYYY-MM-DD
      const m = /^(\d{4})[-\/.年](\d{1,2})[-\/.月](\d{1,2})日?$/.exec(cmNorm(v));
      if (!m) return null;
      const y = +m[1], mo = +m[2], d = +m[3], dt = new Date(Date.UTC(y, mo - 1, d));
      if (dt.getUTCFullYear() !== y || dt.getUTCMonth() !== mo - 1 || dt.getUTCDate() !== d) return null;
      return String(y).padStart(4, '0') + '-' + String(mo).padStart(2, '0') + '-' + String(d).padStart(2, '0');
    }
    function cmSlug(s) { return String(s).normalize('NFKC').trim().replace(/[^A-Za-z0-9_\-]+/g, '_').replace(/^_+|_+$/g, '').slice(0, 40); }
    // 列の値から、型・選択肢・必須・重複不可を推測する
    function cmGuess(name, vals) {
      const ne = vals.filter(v => String(v).trim() !== '');
      const g = { type: 'text', options: [], required: false, unique: false };
      if (!ne.length) return g;
      const lw = ne.map(v => cmNorm(v).toLowerCase());
      const distinct = [...new Set(ne.map(v => String(v).trim()))];
      const flagName = /フラグ|flag|^is_|有無|済|可否/i.test(name);
      if (lw.every(w => CM_TRUE.includes(w) || CM_FALSE.includes(w)) && (lw.some(w => !/^[01]$/.test(w)) || flagName)) g.type = 'bool';
      else if (ne.every(v => cmDate(v) !== null)) g.type = 'date';
      else if (ne.every(v => cmNum(v) !== null) && !/郵便|〒|zip|電話|tel|phone|番号|コード|code|^id$/i.test(name)) g.type = 'number';
      else if (ne.some(v => /\n/.test(v) || String(v).length > 200)) g.type = 'longtext';
      else if (ne.length >= 6 && distinct.length >= 2 && distinct.length <= Math.min(12, Math.floor(ne.length / 3)) && distinct.every(v => v.length <= 50)) { g.type = 'select'; g.options = distinct.sort((a, b) => a.localeCompare(b, 'ja', { numeric: true })); }
      const idLike = /(^|[^a-z])(id|code|no|num)([^a-z]|$)|コード|番号|^id$|ID$/i.test(name);
      if (g.type !== 'bool' && g.type !== 'longtext' && ne.length === vals.length && distinct.length === ne.length && vals.length >= 2 && idLike) { g.unique = true; g.required = true; }
      return g;
    }
    // 1つの値を、列の定義に沿って整える。戻り値は [値, エラー文]
    function cmConvert(f, raw) {
      const s = raw == null ? '' : String(raw);
      if (f.type === 'bool') return [CM_TRUE.includes(cmNorm(s).toLowerCase()), null];
      if (s.trim() === '') return [null, null];
      if (f.type === 'number') { const n = cmNum(s); return n === null ? [null, `「${f.label}」は数値にできません（${s.slice(0, 30)}）`] : [n, null]; }
      if (f.type === 'date') { const d = cmDate(s); return d === null ? [null, `「${f.label}」は日付にできません（${s.slice(0, 30)}）`] : [d, null]; }
      if (f.type === 'select') { const t = s.trim(); return f.options.includes(t) ? [t, null] : [null, `「${f.label}」の値「${t.slice(0, 30)}」が選択肢にありません`]; }
      if (f.type === 'longtext') return s.length > 20000 ? [null, `「${f.label}」が長すぎます（20000文字まで）`] : [s, null];
      return s.trim().length > 1000 ? [null, `「${f.label}」が長すぎます（1000文字まで。長文にすると入ります）`] : [s.trim(), null];
    }

    function csvTableDialog(s) {
      const sc = schemaOf(s);
      let buf = null, step = 1, table = null, cols = [], hasHead = true;
      const file = h('input', { type: 'file', accept: '.csv,.tsv,.txt,text/csv' });
      const enc = h('select', null, h('option', { value: 'auto' }, '自動（UTF-8 → Shift_JIS）'), h('option', { value: 'utf-8' }, 'UTF-8'), h('option', { value: 'shift_jis' }, 'Shift_JIS（Excelの古いCSV）'));
      const area = h('textarea', { placeholder: 'ここに貼り付け、またはファイルを選択', style: 'min-height:150px', class: 'mono', spellcheck: 'false' });
      const headCb = h('input', { type: 'checkbox', checked: true });
      const info = h('div', { class: 'hint', style: 'margin-top:6px' });
      const decode = () => {
        if (!buf) return;
        const d = (label, fatal) => new TextDecoder(label, { fatal }).decode(buf);
        try {
          if (enc.value === 'shift_jis') area.value = d('shift_jis', false);
          else if (enc.value === 'utf-8') area.value = d('utf-8', false);
          else { try { area.value = d('utf-8', true); } catch (e) { area.value = d('shift_jis', false); info.textContent = '文字コードを Shift_JIS と判定しました。'; return; } }
          info.textContent = '';
        } catch (e) { info.textContent = '読み込めませんでした：' + e.message; }
      };
      file.addEventListener('change', async () => {
        const f = file.files[0];
        if (!f) return;
        if (f.size > 8_000_000) { info.textContent = 'ファイルが大きすぎます（8MBまで）'; buf = null; return; }
        buf = await f.arrayBuffer(); decode();
        box._fname = f.name.replace(/\.[^.]+$/, '');
      });
      enc.addEventListener('change', decode);
      const box = h('div');
      const step1 = () => h('div', null,
        h('div', { class: 'fld' }, h('div', { class: 'lab' }, 'CSVファイル'), file),
        h('div', { class: 'fld' }, h('div', { class: 'lab' }, '文字コード'), enc),
        h('div', { class: 'fld' }, h('div', { class: 'lab' }, 'またはデータを貼り付け'), area, info,
          h('label', { style: 'display:inline-flex;gap:6px;align-items:center;margin-top:6px' }, headCb, '1行目は列名'),
          h('div', { class: 'hint', style: 'margin-top:6px' }, '次の画面で、列ごとの要素の定義（キー・表示名・型・必須・重複不可・選択肢）を推測して表示します。取り込む前に、すべて修正できます。')));

      // ---- マッピング画面 ----
      let idIn, titleIn, descIn, colWrap, sumEl, prevEl, timer = 0;
      const rows = () => table.slice(hasHead ? 1 : 0).filter(r => r.some(c => String(c).trim() !== ''));
      function buildCols() {
        const body = rows();
        const used = new Set();
        cols = (table[0] || []).map((n, i) => {
          const name = hasHead ? String(n).trim() : '';
          const vals = body.map(r => (r[i] == null ? '' : String(r[i])));
          const g = cmGuess(name, vals);
          let key = cmSlug(name) || 'col' + (i + 1);
          while (used.has(key)) key += '_' + (i + 1);
          used.add(key);
          return Object.assign({ idx: i, src: name || `列${i + 1}`, on: true, key, label: name || `列${i + 1}`, vals }, g);
        });
        // 全体が空の列は、初期は取り込まない
        cols.forEach(c => { if (!c.vals.some(v => v.trim() !== '')) c.on = false; });
      }
      function validate() {
        const errs = [], on = cols.filter(c => c.on), body = rows();
        const seen = new Set();
        if (!valid(idIn.value.trim())) errs.push('テーブルのIDは、半角英数字・_・-（50文字まで）で入力してください');
        else if (sc && sc.objects.some(o => o.id === idIn.value.trim())) errs.push(`テーブル「${idIn.value.trim()}」はすでにあります。別のIDにしてください`);
        if (!on.length) errs.push('取り込む列がありません');
        if (on.length > 100) errs.push('要素は100個までです');
        if (body.length > 5000) errs.push(`行数が多すぎます（${body.length} 行。5000行まで）`);
        if (!body.length) errs.push('データの行がありません');
        on.forEach(c => {
          if (!valid(c.key)) errs.push(`「${c.src}」のキーは、半角英数字・_・-（50文字まで）で入力してください`);
          else if (seen.has(c.key)) errs.push(`キー「${c.key}」が重複しています`);
          seen.add(c.key);
          if (c.type === 'select' && !c.options.length) errs.push(`「${c.src}」の選択肢を入力してください`);
        });
        const out = [], cellBad = new Map();
        if (!errs.length) {
          const uniq = on.filter(c => c.unique && c.type !== 'bool' && c.type !== 'longtext').map(c => [c, new Map()]);
          body.forEach((r, ri) => {
            const els = {}, line = ri + 1 + (hasHead ? 1 : 0);
            on.forEach(c => {
              const [v, e] = cmConvert({ type: c.type, label: c.label, options: c.options }, r[c.idx]);
              if (e) { errs.push(`${line}行目: ${e}`); cellBad.set(ri + ':' + c.key, 1); }
              else if (v === null && c.required && c.type !== 'bool') { errs.push(`${line}行目: 「${c.label}」は必須です`); cellBad.set(ri + ':' + c.key, 1); }
              els[c.key] = v;
            });
            uniq.forEach(([c, m]) => {
              const v = els[c.key];
              if (v === null || v === undefined) return;
              if (m.has(v)) { errs.push(`${line}行目: 「${c.label}」の値「${String(v).slice(0, 30)}」が重複しています（${m.get(v)}行目と同じ）`); cellBad.set(ri + ':' + c.key, 1); }
              else m.set(v, line);
            });
            const clean = {}; on.forEach(c => { if (els[c.key] !== null && els[c.key] !== undefined) clean[c.key] = els[c.key]; });
            out.push({ elements: clean });
          });
        }
        return { errs, rows: out, on, cellBad, body };
      }
      const valid = k => /^[A-Za-z0-9_\-]{1,50}$/.test(k);
      let last = null;
      function refresh() {
        last = validate();
        const { errs, on, body, cellBad } = last;
        sumEl.className = 'cm-sum' + (errs.length ? ' bad' : '');
        sumEl.textContent = errs.length
          ? `修正が必要です（${errs.length} 件）\n` + errs.slice(0, 12).join('\n') + (errs.length > 12 ? `\n…ほか ${errs.length - 12} 件` : '')
          : `この内容で取り込めます：${body.length} 行・${on.length} 要素`;
        const n = Math.min(5, body.length);
        const prevRows = [];
        for (let ri = 0; ri < n; ri++) prevRows.push(h('tr', { style: 'cursor:default' }, on.map(c => {
          const [v] = cmConvert({ type: c.type, label: c.label, options: c.options }, body[ri][c.idx]);
          return h('td', { class: 't-' + c.type + (cellBad.has(ri + ':' + c.key) ? ' cm-bad' : '') }, v === true ? '✓' : v == null || v === false ? '' : h('div', { class: 'clip' }, String(v).replace(/\s*\n\s*/g, ' ')));
        })));
        prevEl.replaceChildren(h('div', { class: 'lab', style: 'margin:10px 0 4px' }, `取り込み結果のプレビュー（先頭 ${n} 行）`),
          on.length && n ? h('div', { class: 'tablewrap', style: 'max-height:220px' }, h('table', { class: 'grid' },
            h('thead', null, h('tr', null, on.map(c => h('th', { style: 'cursor:default' }, c.label)))), h('tbody', null, prevRows))) : h('div', { class: 'empty' }, '表示するデータがありません'));
      }
      const later = () => { clearTimeout(timer); timer = setTimeout(refresh, 150); };
      function drawCols() {
        colWrap.textContent = '';
        cols.forEach(c => {
          const ex = c.vals.filter(v => v.trim() !== '').slice(0, 3).map(v => v.replace(/\s+/g, ' ').slice(0, 20)).join(' / ');
          const row = h('div', { class: 'fe-row cm-col' + (c.on ? '' : ' off') });
          const key = h('input', { type: 'text', class: 'mono', placeholder: 'キー（例: name）', value: c.key, maxlength: 50, autocomplete: 'off', spellcheck: 'false', oninput: e => { c.key = e.target.value.trim(); later(); } });
          const label = h('input', { type: 'text', placeholder: '表示名', value: c.label, maxlength: 50, oninput: e => { c.label = e.target.value; later(); } });
          const type = h('select', { onchange: e => {
            c.type = e.target.value;
            if (c.type === 'bool') c.required = false;
            if (c.type === 'bool' || c.type === 'longtext') c.unique = false;
            if (c.type === 'select' && !c.options.length) c.options = [...new Set(c.vals.map(v => v.trim()).filter(Boolean))].slice(0, 100);
            drawCols(); refresh();
          } }, TYPES.map(([v, t]) => h('option', { value: v, selected: c.type === v }, t)));
          const opts = c.type === 'select' ? h('div', { class: 'opts' },
            h('input', { type: 'text', placeholder: '選択肢をカンマ（,）で区切って入力', value: c.options.join(','), oninput: e => { c.options = e.target.value.split(/[,、]/).map(x => x.trim()).filter(Boolean); later(); } })) : null;
          const ops = h('div', { class: 'ops' },
            c.type !== 'bool' ? h('label', null, h('input', { type: 'checkbox', checked: !!c.required, onchange: e => { c.required = e.target.checked; refresh(); } }), '必須') : null,
            c.type !== 'bool' && c.type !== 'longtext' ? h('label', null, h('input', { type: 'checkbox', checked: !!c.unique, onchange: e => { c.unique = e.target.checked; refresh(); } }), '重複不可') : null);
          const head = h('div', { class: 'cm-head' },
            h('label', null, h('input', { type: 'checkbox', checked: c.on, onchange: e => { c.on = e.target.checked; row.classList.toggle('off', !c.on); refresh(); } }), `CSVの列「${c.src}」を取り込む`),
            h('span', { class: 'cm-ex' }, ex ? '例: ' + ex : '（値がありません）'));
          row.append(...[head, key, label, type, opts, ops].filter(Boolean));
          colWrap.appendChild(row);
        });
      }
      function step2() {
        const base = cmSlug(box._fname || '') || 'table1';
        idIn = h('input', { type: 'text', class: 'mono', value: base, maxlength: 50, autocomplete: 'off', spellcheck: 'false', oninput: later });
        titleIn = h('input', { type: 'text', value: box._fname || '', maxlength: 100 });
        descIn = h('input', { type: 'text', maxlength: 500, placeholder: '（省略可）' });
        colWrap = h('div'); sumEl = h('div', { class: 'cm-sum' }); prevEl = h('div');
        drawCols();
        const b = h('div', null,
          h('div', { class: 'hint', style: 'margin-bottom:8px;white-space:pre-wrap' }, `CSVの ${table[0].length} 列・${rows().length} 行から、要素の定義を推測しました。キー・表示名・型・必須・重複不可・選択肢は、取り込む前にここで直せます。`),
          h('div', { class: 'cm-meta' }, field('テーブルID', idIn, ID_HINT, { required: true }), field('タイトル', titleIn, '省略するとIDを表示します')),
          field('説明', descIn),
          h('div', { class: 'fld' }, h('div', { class: 'lab' }, '要素のマッピング', h('small', null, '型は値から推測しています。違うときは変更してください')), colWrap),
          sumEl, prevEl);
        refresh();
        return b;
      }
      const goStep = n => {
        step = n;
        box.replaceChildren(n === 1 ? step1() : step2());
        submitBtn.textContent = n === 1 ? '次へ：マッピング' : 'テーブルを作成して取り込む';
        backBtn.hidden = n === 1;
        dlg.classList.toggle('wide', n === 2);
      };
      const submitBtn = h('button', { class: 'btn primary', type: 'submit' }, '次へ：マッピング');
      const backBtn = h('button', { class: 'btn', type: 'button', hidden: true, onclick: () => goStep(1) }, '← 戻る');
      const { dlg } = dialog({
        title: `CSVからテーブルを作成${sc ? '（' + sc.title + '）' : ''}`,
        body: box, left: backBtn, buttons: submitBtn,
        onSubmit: async () => {
          if (step === 1) {
            if (!area.value.trim()) throw new Error('CSVのデータがありません（ファイルを選ぶか、貼り付けてください）');
            hasHead = headCb.checked;
            table = parseCsv(area.value);
            if (!table.length || (hasHead && table.length < 2)) throw new Error(hasHead ? '1行目に列名、2行目以降にデータが必要です' : 'データがありません');
            const w = Math.max(...table.map(r => r.length));
            table.forEach(r => { while (r.length < w) r.push(''); });
            buildCols();
            goStep(2);
            return;
          }
          refresh();
          if (last.errs.length) throw new Error('マッピングを修正してください（画面の赤い表示を参照）');
          const id = idIn.value.trim();
          const fields = last.on.map(c => ({ key: c.key, label: c.label, type: c.type, required: !!c.required, unique: !!c.unique, options: c.type === 'select' ? c.options : [] }));
          await post('objects_save', { s, id, create: '1' }, { title: titleIn.value, description: descIn.value, fields });
          try {
            const r = await post('items_import', { s, o: id }, { rows: last.rows });
            dlg.close();
            toast(`テーブルを作成し、${r.created} 件を取り込みました`);
          } catch (e) {
            try { await post('objects_delete', { s, id }); } catch (_) {}   // 取り込めなかったときは、作ったテーブルも取り消す
            throw new Error('取り込みに失敗したため、テーブルは作成しませんでした。\n' + e.message);
          }
          await loadTree(); expanded.add(s);
          await go(s, id, '');
        }
      });
      goStep(1);
    }

    // ---------- SQL（試し実行。wikiなどへ埋め込むSQLの確認にも使う） ----------
    const SQL_HELP = [
      'SELECT 列, 列 AS 別名 | *  FROM スキーマ.テーブル',
      '  [WHERE 条件]  [ORDER BY 列 [ASC|DESC], …]  [LIMIT 件数 [OFFSET 開始位置]]',
      '',
      '条件:  =  !=  <>  <  <=  >  >=   LIKE（% _、英字は大小無視）   IN (…)   BETWEEN a AND b   IS [NOT] NULL',
      '       AND / OR / NOT / ( )     値: \'文字列\'  数値  TRUE  FALSE  NULL',
      '列: 要素のキーまたは表示名（記号・ハイフンを含むときは "…" で囲む）',
      '    システム列: _id  _created  _updated  _created_by  _updated_by',
      '空欄は、= < > などの比較で常に偽です。空欄の判定は IS NULL / IS NOT NULL を使います。',
      '例: SELECT name, age FROM hr.members WHERE role = \'営業\' AND age >= 30 ORDER BY age DESC LIMIT 10',
    ].join('\n');
    function resultTable(d) {
      const cell = (c, v) => {
        const td = h('td', { class: 't-' + (c.type || 'text') });
        if (v === true) td.textContent = '✓';
        else if (v != null && v !== false) td.appendChild(h('div', { class: 'clip' }, String(v).replace(/\s*\n\s*/g, ' ')));
        return td;
      };
      return h('div', { class: 'tablewrap', style: 'max-height:320px' }, h('table', { class: 'grid' },
        h('thead', null, h('tr', null, d.columns.map(c => h('th', { style: 'cursor:default' }, c.label)))),
        h('tbody', null, d.rows.map(r => h('tr', { style: 'cursor:default' }, d.columns.map((c, i) => cell(c, r.v[i])))))));
    }
    function sqlDialog(initial) {
      const area = h('textarea', { class: 'mono', spellcheck: 'false', style: 'min-height:110px', value: initial });
      const out = h('div', { style: 'margin-top:12px' });
      const run = async () => {
        out.textContent = '';
        const d = await post('query', { sql64: b64(area.value) });
        const from = d.total ? d.offset + 1 : 0, to = d.offset + d.rows.length;
        out.append(
          h('div', { class: 'info', style: 'margin-bottom:6px' }, `${d.table.schema_title} / ${d.table.title}：該当 ${d.total} 件` + (d.rows.length < d.total ? `（${from}〜${to} 件目を表示）` : '')),
          d.columns.length && d.rows.length ? resultTable(d) : h('div', { class: 'empty' }, '該当するオブジェクトがありません'));
      };
      dialog({
        title: 'SQL',
        body: [h('div', { class: 'fld' }, area, h('details', { style: 'margin-top:6px' }, h('summary', { class: 'hint', style: 'cursor:pointer' }, '書き方'),
          h('pre', { class: 'hint mono', style: 'white-space:pre-wrap;margin:6px 0 0' }, SQL_HELP))), out],
        buttons: h('button', { class: 'btn primary', type: 'submit' }, '実行'),
        onSubmit: run,
      });
      area.focus();
      area.addEventListener('keydown', e => { if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') { e.preventDefault(); area.closest('form').requestSubmit(); } });
    }

    async function afterItemChange() {
      const d = await api('items', { s: cur.s, o: cur.o });
      coll = d;
      await loadTree();
      renderSide();
      drawObjects();
    }


    // ---------- 起動 ----------
    $('menu').addEventListener('click', () => document.body.classList.toggle('side-closed'));
    $('filter').addEventListener('input', renderSide);
    $('addSchema').addEventListener('click', () => schemaDialog(null));
    // ヘッダーの「＋ 作成」: いま開いている場所に応じて、作れるものを選ぶ
    $('newDb').addEventListener('click', e => {
      const here = cur.s && cur.o && coll && coll.objects && coll.objects.id === cur.o;
      window.MetisaUI.menu(e.currentTarget, [
        { label: 'スキーマを作成', run: () => schemaDialog(null) },
        cur.s ? { label: 'テーブルを作成（このスキーマ）', run: () => objectsDialog(cur.s, null) } : null,
        cur.s ? { label: 'CSVからテーブルを作成（このスキーマ）', run: () => csvTableDialog(cur.s) } : null,
        here ? { label: 'オブジェクトを追加（このテーブル）', disabled: !coll.objects.fields.length, run: () => itemDialog(null) } : null
      ]);
    });
    $('homeLink').addEventListener('click', e => { if (e.ctrlKey || e.metaKey || e.shiftKey) return; e.preventDefault(); go('', '', ''); });
    if (window.innerWidth <= 720) document.body.classList.add('side-closed');

    window.addEventListener('popstate', () => {
      const q = new URLSearchParams(location.search);
      closeDialogs();
      cur = { s: q.get('s') || '', o: q.get('o') || '', id: q.get('id') || '' };
      show();
    });

    loadTree().then(() => go(INIT.s, INIT.o, INIT.id, 'replace'))
      .catch(e => { setContent(h('div', { class: 'dlg-err' }, '読み込みに失敗しました：' + e.message)); });
  })();
  </script>
  </body>
  </html>
  HTML

  # ---------- ルーティング ----------

  # Rubyの CGI は POST のとき QUERY_STRING を読まないため、
  # POST（保存）でも URL の ?action=... を拾えるようにする。
  def requested_action(cgi)
    act = cgi['action'].to_s
    act = Array(CGI.parse(ENV['QUERY_STRING'].to_s)['action']).first.to_s if act.empty?
    act
  end

  API_ACTIONS = %w[tree recent schema_save schema_delete objects_save objects_delete items item_save items_import item_delete export query].freeze

  def dispatch(cgi)
    action = requested_action(cgi)
    case action
          when *API_ACTIONS
      email = current_email(cgi)
      return send_json(cgi, { ok: false, error: 'login required' }, 'AUTH_REQUIRED') unless email

      case action
      when 'tree'           then handle_tree(cgi)
      when 'recent'         then handle_recent(cgi)
      when 'schema_save'    then handle_schema_save(cgi)
      when 'schema_delete'  then handle_schema_delete(cgi)
      when 'objects_save'   then handle_objects_save(cgi)
      when 'objects_delete' then handle_objects_delete(cgi)
      when 'items'          then handle_items(cgi)
      when 'item_save'      then handle_item_save(cgi, email)
      when 'items_import'   then handle_items_import(cgi, email)
      when 'item_delete'    then handle_item_delete(cgi)
      when 'query'          then handle_query(cgi)
      when 'export'         then handle_export(cgi)
      end
    else
      email = current_email(cgi)
      t     = requested_target(cgi)
      if email
        init = t['s'].empty? ? { 's' => '', 'o' => '', 'id' => '' } : t
        page = PAGE.sub('{{SCRIPT_JS}}') { js_literal(script_path) }
                   .sub('{{INIT_JS}}') { js_json(init) }
                   .sub('{{SCRIPT_HTML}}') { CGI.escapeHTML(script_path) }
                   .sub('{{EMAIL}}') { CGI.escapeHTML(email) }
        send_html(cgi, page)
      else
        qs = target_query(t)
        login_url = script_path + '?action=login' + (qs.empty? ? '' : "&#{qs}")
        send_html(cgi, LOGIN_PAGE.sub('{{LOGIN_URL}}') { CGI.escapeHTML(login_url) })
      end
    end
  end

end
