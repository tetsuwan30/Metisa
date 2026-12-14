# frozen_string_literal: true
require 'json'
require 'securerandom'

module Metisa
  # 利用者から届いた文字列の整形と、ID の決まり。各アプリの clean_* / valid_name? / new_*_id は、ここに任せる。
  module Input
    module_function

    NAME_RE = /\A[A-Za-z0-9_\-]{1,50}\z/

    # ID・スキーマ名などに使える名前か（半角英数字・_・-、50文字まで）
    def valid_name?(name)
      name.to_s.match?(NAME_RE)
    end

    # 日時＋ランダム文字列の ID（作成順に並ぶ）。exists に「その ID がもう使われているか」を渡す
    def new_id
      loop do
        id = Time.now.strftime('%Y%m%d-%H%M%S') + '-' + SecureRandom.hex(3)
        return id unless yield(id)
      end
    end

    # UTF-8 として不正なバイトを除く
    def scrub(raw)
      raw.to_s.dup.force_encoding('UTF-8').scrub
    end

    # 1行の文字列（制御文字は空白にし、前後の空白を除く）。max を超えた分は切る
    def line(raw, max = nil)
      t = scrub(raw).gsub(/[[:cntrl:]]+/, ' ').strip
      t = t[0, max].to_s.strip if max
      t
    end

    # タイトルなど。空なら fallback
    def label(raw, max, fallback)
      t = line(raw, max)
      t.empty? ? fallback : t
    end

    # 制御文字の除去だけ（multiline: true なら改行・タブを残す。false なら制御文字を空白にする）。前後の空白は残す
    def text(raw, multiline: false)
      t = scrub(raw)
      if multiline
        t.gsub(/\r\n?/, "\n").gsub(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/, '')
      else
        t.gsub(/[[:cntrl:]]+/, ' ')
      end
    end

    # タグ／ラベルの一覧に整える。raw は 配列・JSON配列の文字列・「,」「、」区切りの文字列 のどれでもよい。
    #   先頭の # は除き、< > " ' & は取り、空白は1つにまとめる。大文字小文字だけ違うものは1つにし、len 文字・max 個まで。
    #   split: 文字列を区切る正規表現（既定は , 、 改行。空白でも区切るなら /[,、\s]+/ を渡す）
    def tags(raw, max: 12, len: 30, split: /[,、\n]/)
      list = raw
      if raw.is_a?(String)
        txt = scrub(raw)
        list = begin
          parsed = JSON.parse(txt)
          parsed.is_a?(Array) ? parsed : txt.split(split)
        rescue JSON::ParserError
          txt.split(split)
        end
      end
      return [] unless list.is_a?(Array)
      seen = {}
      out = []
      list.each do |t|
        t = scrub(t).gsub(/[[:cntrl:]]/, ' ').gsub(/[<>"'&]/, '').sub(/\A[#＃]+/, '').gsub(/[[:space:]]+/, ' ').strip
        t = t[0, len].strip
        next if t.empty?
        key = t.downcase
        next if seen[key]
        seen[key] = true
        out << t
        break if out.length >= max
      end
      out
    end

    # 本文（説明・コメント）。改行・タブを残す
    def body(raw)
      text(raw, multiline: true)
    end

    # 改行・タブ・復帰だけ残して制御文字を除き、max で切る（前後の空白は残す）
    def plain(raw, max)
      scrub(raw).gsub(/[\x00-\x08\x0B\x0C\x0E-\x1F]/, '')[0, max].to_s
    end
  end
end
