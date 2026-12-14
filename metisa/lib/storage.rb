# frozen_string_literal: true
require 'json'
require 'fileutils'
require 'securerandom'

module Metisa
  # Shared file storage primitives. Keeps the file-based design compatible with
  # Ruby 2.6 and ordinary CGI hosting (no database or external gem required).
  module Storage
    module_function

    def ensure_dir(path, mode = 0o700)
      FileUtils.mkdir_p(path, mode: mode)
      path
    end

    def read_json(path, default = nil)
      return default unless File.file?(path)
      JSON.parse(File.read(path, encoding: 'utf-8'))
    rescue JSON::ParserError, SystemCallError, IOError
      default
    end

    # Write in the destination directory and rename atomically so readers do
    # not observe a partially-written JSON document.
    def write(path, content, mode = 0o600)
      ensure_dir(File.dirname(path))
      tmp = "#{path}.#{Process.pid}.#{SecureRandom.hex(6)}.tmp"
      begin
        File.open(tmp, File::WRONLY | File::CREAT | File::EXCL, mode) do |file|
          file.write(content.to_s)
          file.flush
          file.fsync
        end
        File.chmod(mode, tmp)
        File.rename(tmp, path)
      ensure
        File.delete(tmp) if File.exist?(tmp)
      end
      true
    end

    def write_json(path, object, pretty = false)
      content = pretty ? JSON.pretty_generate(object) : JSON.generate(object)
      write(path, content)
    end

    # Advisory lock shared by all requests using the same lock file.
    def with_lock(path)
      ensure_dir(File.dirname(path))
      File.open(path, File::RDWR | File::CREAT, 0o600) do |file|
        file.flock(File::LOCK_EX)
        begin
          yield
        ensure
          file.flock(File::LOCK_UN)
        end
      end
    end
  end
end
