# frozen_string_literal: true

require 'json'

module JWT
  # @api private
  class JSON
    class << self
      def generate(data)
        ::JSON.generate(data)
      end

      def parse(data)
        allow = JWT.configuration.decode.allow_duplicate_json_keys
        return ::JSON.parse(data) if allow.nil? || !supports_duplicate_key_option?

        ::JSON.parse(data, allow_duplicate_key: allow)
      rescue ::JSON::ParserError => e
        raise JWT::DuplicateKeyError, 'Duplicate JSON key', cause: nil if e.message.start_with?('duplicate key ')

        raise
      end

      def supports_duplicate_key_detection?
        # Older versions are affected by CVE-2026-33210 (GHSA-3m6g-2423-7cp3)
        Gem::Version.new(::JSON::VERSION) >= Gem::Version.new('2.19.2')
      end

      private

      def supports_duplicate_key_option?
        Gem::Version.new(::JSON::VERSION) >= Gem::Version.new('2.13.0')
      end
    end
  end
end
