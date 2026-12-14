# frozen_string_literal: true
require 'cgi'
require 'uri'

module Metisa
  # HTMLの無害化で、アプリ共通の部分。
  #   transform … HTMLをタグごとに分けて走査する。タグの許可・属性の取捨は、アプリ側のブロックが決める
  #   attr_value / safe_url … 属性値の取り出しと、http(s)/mailto だけを許すURLの確認
  # （wiki は独自のウィジェットの決まりを、feed は取り込んだ記事の整形を、それぞれ自分のブロックで書く）
  module Sanitize
    module_function

    TAG_OR_LT = %r{<(/?)([a-zA-Z][a-zA-Z0-9]*)\b([^>]*)>|<}

    # コメントを捨て、タグごとにブロックへ渡す。ブロックの戻り値（文字列）が、そのタグの置き換えになる。
    # タグとして閉じていない「<」は、文字として &lt; にする。
    def transform(html)
      src = html.to_s.gsub(/<!--.*?-->/m, '')
      src.gsub(TAG_OR_LT) do
        m = Regexp.last_match
        m[2] ? yield(m[1], m[2].downcase, m[3].to_s).to_s : '&lt;'
      end
    end

    # 属性 name の値（"…" / '…' / 引用符なし）。無ければ nil
    def attr_value(attrs, name)
      m = attrs.match(/(?:\A|[\s"'\/])#{name}\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))/i)
      m && (m[1] || m[2] || m[3])
    end

    # http(s) と mailto だけを許す。相対URLは base で絶対にする。不可なら nil
    def safe_url(raw, base = '')
      u = CGI.unescapeHTML(raw.to_s).gsub(/[\u0000- \u007F]/, '')
      return nil if u.empty?
      return nil if u.match?(/\A[a-z][a-z0-9+.-]*:/i) && !u.match?(/\A(https?:|mailto:)/i)
      abs = begin
        u.match?(/\A(https?:|mailto:)/i) ? u : URI.join(base.to_s, u).to_s
      rescue URI::Error
        nil
      end
      return nil unless abs && abs.match?(/\A(https?:|mailto:)/i)
      abs[0, 2000]
    end
  end
end
