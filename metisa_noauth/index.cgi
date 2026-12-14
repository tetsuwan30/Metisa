#!/usr/local/bin/ruby2.6
# coding: utf-8
# Metisa 共通エントリーポイント（Ruby 2.6 / CGI）

ENV['TZ'] ||= 'Asia/Tokyo'
require 'cgi'
require 'fileutils'
require_relative 'lib/bootstrap'

begin
  FileUtils.mkdir_p(File.join(Metisa::ROOT, 'data'), mode: 0705)
  Metisa.run(CGI.new)
rescue StandardError => e
  warn "[metisa] #{e.class}: #{e.message}"
  begin
    CGI.new.out('type' => 'text/html; charset=utf-8', 'status' => '500 Internal Server Error') do
      '<!doctype html><html lang="ja"><meta charset="utf-8"><title>Metisa Error</title><body><h1>エラーが発生しました</h1><p>時間をおいて再度お試しください。</p></body></html>'
    end
  rescue StandardError
    nil
  end
end
