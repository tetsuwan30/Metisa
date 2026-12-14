# frozen_string_literal: true
require 'strscan'

# 共通のSQLエンジン（読み取り専用の SELECT だけ）。DBアプリと、Wikiの「DB表」ウィジェットの両方が使う。
#   Metisa::Sql.run(sql, store)
#     store は次のメソッドを持つもの（DbApp / WikiApp がそのまま渡せる）:
#       objects_exists?(s, o)  read_json(path, default)  objects_meta_path(s, o)
#       schema_meta_path(s)    item_ids(s, o)             read_item(s, o, id)
#     戻り値: { table:, columns:, rows:, total:, offset: } ／ 誤りは Metisa::Sql::SqlError
#   文法は apps/db.rb の画面の「SQLの書き方」を参照。
module Metisa
  module Sql
    module_function


    class SqlError < StandardError; end

    SQL_MAX_LENGTH   = 2000
    SQL_DEFAULT_ROWS = 200
    SQL_MAX_ROWS     = 1000
    SQL_MAX_IN       = 200
    SQL_MAX_DEPTH    = 40
    SQL_KEYWORDS     = %w[select from where order by limit offset asc desc and or not in like is null between true false as].freeze
    SQL_SYS_COLUMNS  = { '_id' => 'id', '_created' => 'created', '_updated' => 'updated',
                         '_created_by' => 'created_by', '_updated_by' => 'updated_by' }.freeze

    def sql_tokenize(sql)
      ss = StringScanner.new(sql)
      toks = []
      quoted = lambda do |q|
        buf = +''
        loop do
          raise SqlError, "#{q} が閉じていません" if ss.eos?
          if ss.scan(/#{q}#{q}/) then buf << q
          elsif ss.scan(/#{q}/) then break
          else buf << ss.getch
          end
        end
        buf
      end
      until ss.eos?
        next if ss.skip(/\s+/)
        if ss.skip(/'/) then toks << [:str, quoted.call("'")]
        elsif ss.skip(/"/) then toks << [:qid, quoted.call('"')]
        elsif ss.skip(/`/) then toks << [:qid, quoted.call('`')]
        elsif (m = ss.scan(/-?\d+(?:\.\d+)?(?![[:alnum:]_\-])/)) then toks << [:num, m.include?('.') ? m.to_f : m.to_i]
        elsif (m = ss.scan(/<>|!=|<=|>=|=|<|>/)) then toks << [:op, m == '<>' ? '!=' : m]
        elsif (m = ss.scan(/[(),*.;]/)) then toks << [:p, m]
        elsif (m = ss.scan(/[[:alnum:]_][[:alnum:]_\-]*/)) then toks << [:id, m]
        else raise SqlError, "解釈できない文字があります: #{ss.getch}"
        end
      end
      toks
    end

    class SqlParser
      def initialize(sql)
        @t = Sql.sql_tokenize(sql)
        @i = 0
        @depth = 0
      end

      def parse
        expect_kw('select')
        cols = parse_select_list
        expect_kw('from')
        schema = parse_name('スキーマ名')
        raise SqlError, 'FROM は「スキーマ.テーブル」の形で書いてください（例: FROM hr.members）' unless accept_p('.')
        objects = parse_name('テーブル名')
        where = accept_kw('where') ? parse_expr : nil
        order = []
        if accept_kw('order')
          expect_kw('by')
          loop do
            name = parse_colname
            dir = accept_kw('desc') ? -1 : (accept_kw('asc'); 1)
            order << [name, dir]
            break unless accept_p(',')
          end
        end
        limit = offset = nil
        if accept_kw('limit')
          limit = parse_uint
          if accept_p(',')   # LIMIT 開始位置, 件数
            offset = limit
            limit = parse_uint
          elsif accept_kw('offset')
            offset = parse_uint
          end
        end
        accept_p(';')
        raise SqlError, "余分な指定があります: #{describe(peek)}" if peek
        { cols: cols, schema: schema, objects: objects, where: where, order: order, limit: limit, offset: offset }
      end

      private

      def peek(n = 0) @t[@i + n] end
      def advance; tok = @t[@i]; @i += 1; tok end

      def describe(tok)
        return '文の終わり' unless tok
        tok[0] == :str ? "'#{tok[1]}'" : tok[1].to_s
      end

      def kw?(tok, name) tok && tok[0] == :id && tok[1].downcase == name end
      def accept_kw(name) kw?(peek, name) ? (advance; true) : false end
      def accept_p(c) (peek && peek[0] == :p && peek[1] == c) ? (advance; true) : false end

      def expect_kw(name)
        raise SqlError, "#{name.upcase} が必要です（#{describe(peek)} の位置）" unless accept_kw(name)
      end

      def expect_p(c)
        raise SqlError, "「#{c}」が必要です（#{describe(peek)} の位置）" unless accept_p(c)
      end

      def parse_name(what)
        tok = peek
        ok = tok && (tok[0] == :qid || (tok[0] == :id && !SQL_KEYWORDS.include?(tok[1].downcase)))
        raise SqlError, "#{what}が必要です（#{describe(tok)} の位置）" unless ok
        advance[1]
      end

      def parse_colname
        parse_name('列名')
      end

      def parse_uint
        tok = peek
        raise SqlError, "整数が必要です（#{describe(tok)} の位置）" unless tok && tok[0] == :num && tok[1].is_a?(Integer) && tok[1] >= 0
        advance[1]
      end

      def parse_select_list
        return [:all] if accept_p('*')
        cols = []
        loop do
          name = parse_colname
          raise SqlError, '集計関数（COUNT など）や式には未対応です。列名だけを指定してください' if peek && peek[0] == :p && peek[1] == '('
          as = nil
          if accept_kw('as')
            tok = advance
            raise SqlError, 'AS のあとに別名が必要です' unless tok && %i[id qid str].include?(tok[0])
            as = tok[1].to_s
          end
          cols << [name, as]
          break unless accept_p(',')
        end
        cols
      end

      # ---- 条件式 ----
      def nest
        @depth += 1
        raise SqlError, '条件が深く入れ子になりすぎています' if @depth > SQL_MAX_DEPTH
        yield
      ensure
        @depth -= 1
      end

      def parse_expr
        nest do
          left = parse_and
          left = [:or, left, parse_and] while accept_kw('or')
          left
        end
      end

      def parse_and
        left = parse_not
        left = [:and, left, parse_not] while accept_kw('and')
        left
      end

      def parse_not
        nest { accept_kw('not') ? [:not, parse_not] : parse_predicate }
      end

      def parse_operand
        tok = peek
        raise SqlError, '値または列名が必要です' unless tok
        case tok[0]
        when :str, :num then advance; [:lit, tok[1]]
        when :qid then advance; [:col, tok[1]]
        when :id
          low = tok[1].downcase
          if low == 'true' then advance; [:lit, true]
          elsif low == 'false' then advance; [:lit, false]
          elsif low == 'null' then advance; [:lit, nil]
          elsif SQL_KEYWORDS.include?(low) then raise SqlError, "ここに #{tok[1]} は書けません（列名なら \"#{tok[1]}\" のように囲んでください）"
          else advance; [:col, tok[1]]
          end
        else raise SqlError, "値または列名が必要です（#{describe(tok)} の位置）"
        end
      end

      def parse_literal
        op = parse_operand
        raise SqlError, 'IN の中には、値だけを書けます' unless op[0] == :lit
        op[1]
      end

      def parse_predicate
        if accept_p('(')
          e = parse_expr
          expect_p(')')
          return e
        end
        left = parse_operand
        tok = peek
        if tok && tok[0] == :op
          advance
          return [:cmp, tok[1], left, parse_operand]
        end
        if accept_kw('is')
          neg = accept_kw('not')
          expect_kw('null')
          return [:null, neg, left]
        end
        neg = accept_kw('not')
        if accept_kw('like')
          [:like, neg, left, parse_operand]
        elsif accept_kw('in')
          expect_p('(')
          list = []
          loop do
            list << parse_literal
            raise SqlError, "IN の値は#{SQL_MAX_IN}個までです" if list.size > SQL_MAX_IN
            break unless accept_p(',')
          end
          expect_p(')')
          [:in, neg, left, list]
        elsif accept_kw('between')
          a = parse_operand
          expect_kw('and')
          [:between, neg, left, a, parse_operand]
        else
          raise SqlError, "比較演算子（= < > LIKE IN など）が必要です（#{describe(peek)} の位置）"
        end
      end
    end

    # 列名を、テーブルの定義（キー／表示名）またはシステム列に結びつける
    def sql_bind_column(name, fields)
      f = fields.find { |x| x['key'] == name } || fields.find { |x| x['label'] == name } ||
          fields.find { |x| x['key'].casecmp?(name) }
      return [:col, f['key'], :field, f['type'], f['label']] if f
      sys = SQL_SYS_COLUMNS[name.downcase]
      return [:col, sys, :sys, 'text', name] if sys
      avail = fields.map { |x| x['key'] } + SQL_SYS_COLUMNS.keys
      raise SqlError, "列「#{name}」がありません。使える列: #{avail.join(', ')}"
    end

    def sql_bind(node, fields)
      case node[0]
      when :col then sql_bind_column(node[1], fields)
      when :lit then node
      when :or, :and then [node[0], sql_bind(node[1], fields), sql_bind(node[2], fields)]
      when :not then [:not, sql_bind(node[1], fields)]
      when :cmp then [:cmp, node[1], sql_bind(node[2], fields), sql_bind(node[3], fields)]
      when :like then [:like, node[1], sql_bind(node[2], fields), sql_bind(node[3], fields)]
      when :in then [:in, node[1], sql_bind(node[2], fields), node[3]]
      when :null then [:null, node[1], sql_bind(node[2], fields)]
      when :between then [:between, node[1], sql_bind(node[2], fields), sql_bind(node[3], fields), sql_bind(node[4], fields)]
      end
    end

    def sql_value(node, item)
      return node[1] if node[0] == :lit
      _, key, kind, type = node
      v = if kind == :sys then item[key]
          else item['elements'].is_a?(Hash) ? item['elements'][key] : nil
          end
      v = false if v.nil? && type == 'bool'
      v
    end

    # 大小を比べる。空欄（nil）や比べられない組み合わせは nil
    def sql_compare(a, b)
      return nil if a.nil? || b.nil?
      a = Float(a) if a.is_a?(String) && b.is_a?(Numeric) && a.match?(NUMBER_RE)
      b = Float(b) if b.is_a?(String) && a.is_a?(Numeric) && b.match?(NUMBER_RE)
      if a.is_a?(Numeric) && b.is_a?(Numeric) then a <=> b
      elsif a == true || a == false || b == true || b == false then a.to_s <=> b.to_s
      else a.to_s <=> b.to_s
      end
    end

    # LIKE（% = 任意の文字列、_ = 任意の1文字）。正規表現を使わず、最悪でも 文字数×パターン長 で終わる
    def sql_like?(text, pattern)
      t = text.to_s.downcase.chars
      p = pattern.to_s.downcase.chars
      ti = pi = 0
      star = nil
      mark = 0
      while ti < t.size
        if pi < p.size && (p[pi] == '_' || p[pi] == t[ti])
          ti += 1
          pi += 1
        elsif pi < p.size && p[pi] == '%'
          star = pi
          mark = ti
          pi += 1
        elsif star
          pi = star + 1
          mark += 1
          ti = mark
        else
          return false
        end
      end
      pi += 1 while pi < p.size && p[pi] == '%'
      pi == p.size
    end

    def sql_eval(node, item)
      case node[0]
      when :or then sql_eval(node[1], item) || sql_eval(node[2], item)
      when :and then sql_eval(node[1], item) && sql_eval(node[2], item)
      when :not then !sql_eval(node[1], item)
      when :cmp
        c = sql_compare(sql_value(node[2], item), sql_value(node[3], item))
        return false if c.nil?
        case node[1]
        when '=' then c == 0
        when '!=' then c != 0
        when '<' then c < 0
        when '<=' then c <= 0
        when '>' then c > 0
        else c >= 0
        end
      when :like
        v = sql_value(node[2], item)
        return false if v.nil?
        r = sql_like?(v, sql_value(node[3], item))
        node[1] ? !r : r
      when :in
        v = sql_value(node[2], item)
        return false if v.nil?
        r = node[3].any? { |x| sql_compare(v, x) == 0 }
        node[1] ? !r : r
      when :null
        r = sql_value(node[2], item).nil?
        node[1] ? !r : r
      when :between
        v = sql_value(node[2], item)
        lo = sql_compare(v, sql_value(node[3], item))
        hi = sql_compare(v, sql_value(node[4], item))
        return false if lo.nil? || hi.nil?
        r = lo >= 0 && hi <= 0
        node[1] ? !r : r
      end
    end

    def run(sql, store)
      sql = sql.to_s.dup.force_encoding('UTF-8').scrub.strip
      raise SqlError, 'SQLを入力してください' if sql.empty?
      raise SqlError, "SQLは#{SQL_MAX_LENGTH}文字までです" if sql.length > SQL_MAX_LENGTH

      q = SqlParser.new(sql).parse
      s = q[:schema]
      o = q[:objects]
      raise SqlError, "「#{s}.#{o}」が見つかりません" unless store.objects_exists?(s, o)

      meta   = store.read_json(store.objects_meta_path(s, o), {})
      fields = Array(meta['fields'])
      cols   = if q[:cols] == [:all]
                 fields.map { |f| [:col, f['key'], :field, f['type'], f['label']] }
               else
                 q[:cols].map { |name, as| c = sql_bind_column(name, fields); as ? c[0, 4] + [as] : c }
               end
      where  = q[:where] ? sql_bind(q[:where], fields) : nil
      order  = q[:order].map { |name, dir| [sql_bind_column(name, fields), dir] }

      items = store.item_ids(s, o).map { |id| store.read_item(s, o, id) }.compact
      items = items.select { |it| sql_eval(where, it) } if where
      unless order.empty?
        keyed = items.each_with_index.map { |it, i| [it, i] }
        keyed.sort! do |(a, ai), (b, bi)|
          r = 0
          order.each do |col, dir|
            x = sql_value(col, a)
            y = sql_value(col, b)
            c = if x.nil? && y.nil? then 0
                elsif x.nil? then 1       # 空欄は、昇順でも降順でも最後
                elsif y.nil? then -1
                else (sql_compare(x, y) || 0) * dir
                end
            if c != 0
              r = c
              break
            end
          end
          r != 0 ? r : ai <=> bi
        end
        items = keyed.map(&:first)
      end

      total  = items.size
      limit  = [q[:limit] || SQL_DEFAULT_ROWS, SQL_MAX_ROWS].min
      offset = q[:offset] || 0
      rows = (items[offset, limit] || []).map do |it|
        { id: it['id'], v: cols.map { |c| sql_value(c, it) } }
      end
      smeta = store.read_json(store.schema_meta_path(s), {})
      { table: { schema: s, objects: o, title: meta['title'].to_s.empty? ? o : meta['title'],
                 schema_title: smeta['title'].to_s.empty? ? s : smeta['title'] },
        columns: cols.map { |c| { key: c[1], label: (c[4] || c[1]).to_s, type: c[3] } },
        rows: rows, total: total, offset: offset }
    end
  end
end
