# frozen_string_literal: true

require 'json'

module SpecSupport
  module TestKeys
    KEY_FIXTURE_PATH = File.join(__dir__, '..', 'fixtures', 'keys')
    RFC9964_FIXTURE_PATH = File.join(__dir__, '..', 'fixtures', 'rfc9964')

    def test_pkey(key)
      TestKeys.keys[key] ||= read_pkey(key)
    end

    def read_pkey(key)
      OpenSSL::PKey.read(File.read(File.join(KEY_FIXTURE_PATH, key)))
    end

    def test_ml_dsa_key(alg)
      TestKeys.keys[alg] ||= OpenSSL::PKey.generate_key(alg)
    end

    # The JWK and JWS examples from RFC 9964 appendix A.1
    def rfc9964_example(alg)
      ::JSON.parse(File.read(File.join(RFC9964_FIXTURE_PATH, "#{alg.downcase}.json")))
    end

    def ml_dsa_supported?
      TestKeys.ml_dsa_supported?
    end

    def self.keys
      @keys ||= {}
    end

    # Ask OpenSSL and not JWT::JWA::MlDsa.supported?, since the specs stub that
    def self.ml_dsa_supported?
      return @ml_dsa_supported if defined?(@ml_dsa_supported)

      @ml_dsa_supported = begin
        OpenSSL::PKey.generate_key('ML-DSA-44')
        true
      rescue StandardError => e
        # CI sets this on the jobs whose OpenSSL has ML-DSA, so the specs fail there instead of skipping
        raise "ML-DSA is required, but #{OpenSSL::OPENSSL_LIBRARY_VERSION} doesn't have it: #{e.message}" if ENV['REQUIRE_ML_DSA'] == 'true'

        false
      end
    end
  end
end
