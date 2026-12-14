# frozen_string_literal: true
require 'fileutils'

module Metisa
  # 削除は、ファイルを消さずに「ゴミ箱」のフォルダへ移すだけ（<日時>_<名前>）。全アプリ共通。
  module Trash
    module_function

    def stamp
      Time.now.strftime('%Y%m%d%H%M%S')
    end

    # path を trash_dir へ移す。名前は「<日時>_<name>」
    def move(trash_dir, path, name, at = stamp)
      FileUtils.mkdir_p(trash_dir, mode: 0o700)
      File.rename(path, File.join(trash_dir, "#{at}_#{name}"))
    end

    # 1つの文書に付く複数のファイル（<id>.<ext>）と、履歴フォルダを、同じ日時でまとめて移す
    def move_document(trash_dir, data_dir, id, exts, history_dir = nil)
      at = stamp
      exts.each do |ext|
        src = File.join(data_dir, "#{id}.#{ext}")
        move(trash_dir, src, "#{id}.#{ext}", at) if File.file?(src)
      end
      move(trash_dir, history_dir, "#{id}.history", at) if history_dir && Dir.exist?(history_dir)
      at
    end
  end
end
