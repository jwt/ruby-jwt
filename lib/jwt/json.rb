# frozen_string_literal: true

require 'json'

module JWT
  # @api private
  class JSON
    SAFE_STRICT_VERSIONS = [
      Gem::Requirement.new('>= 2.13.0', '<= 2.13.1'),
      Gem::Requirement.new('~> 2.15.0', '>= 2.15.2.1'),
      Gem::Requirement.new('~> 2.17.0', '>= 2.17.1.2'),
      Gem::Requirement.new('~> 2.18.0', '>= 2.18.3'),
      Gem::Requirement.new('>= 2.19.2')
    ].freeze
    private_constant :SAFE_STRICT_VERSIONS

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
        # Only enable strict parsing on versions unaffected by CVE-2026-33210.
        version = Gem::Version.new(::JSON::VERSION)
        SAFE_STRICT_VERSIONS.any? { |requirement| requirement.satisfied_by?(version) }
      end

      private

      def supports_duplicate_key_option?
        Gem::Version.new(::JSON::VERSION) >= Gem::Version.new('2.13.0')
      end
    end
  end
end
