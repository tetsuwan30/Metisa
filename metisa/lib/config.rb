# frozen_string_literal: true
require 'json'

module Metisa
  module Config
    ROOT = File.expand_path('..', File.dirname(__FILE__))
    PATH = File.join(ROOT, 'config', 'config.json')

    def self.load
      @config ||= JSON.parse(File.read(PATH, encoding: 'utf-8'))
    end
  end
end
