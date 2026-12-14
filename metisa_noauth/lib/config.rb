# frozen_string_literal: true
require 'json'

module Metisa
  module Config
    ROOT = File.expand_path('..', File.dirname(__FILE__))
    PATH = File.join(ROOT, 'config', 'config.json')

    NONE_EMAIL = 'me@metisa.local'

    def self.load
      @config ||= begin
        c = JSON.parse(File.read(PATH, encoding: 'utf-8'))
        if c['auth_mode'] == 'none'
          # 認証なし（コンテナ版など）：ユーザーは1人だけ。許可メールも、そのユーザーだけにする
          me = c['single_user_email'].to_s.strip.downcase
          me = NONE_EMAIL if me.empty? || !me.include?('@')
          c['single_user_email'] = me
          c['allowed_emails'] = [me]
        end
        c
      end
    end
  end
end
