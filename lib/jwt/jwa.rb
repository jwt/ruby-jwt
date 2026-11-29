# frozen_string_literal: true

require 'openssl'

require_relative 'jwa/signing_algorithm'
require_relative 'jwa/ecdsa'
require_relative 'jwa/hmac'
require_relative 'jwa/none'
require_relative 'jwa/ps'
require_relative 'jwa/rsa'
require_relative 'jwa/unsupported'
require_relative 'jwa/verifier_context'
require_relative 'jwa/signer_context'

module JWT
  # The JWA module contains all supported algorithms.
  module JWA
    class << self
      # @api private
      def resolve(algorithm)
        return find(algorithm) if algorithm.is_a?(String) || algorithm.is_a?(Symbol)

        raise ArgumentError, 'Algorithm must be provided' if algorithm.nil?

        raise ArgumentError, 'Custom algorithms are required to include JWT::JWA::SigningAlgorithm' unless algorithm.is_a?(SigningAlgorithm)

        algorithm
      end

      # @api private
      def resolve_and_sort(algorithms:, preferred_algorithm:)
        Array(algorithms).map { |alg| JWA.resolve(alg) }
                         .partition { |alg| alg.valid_alg?(preferred_algorithm) }
                         .flatten
      end

      # @api private
      def create_signer(algorithm:, key:)
        if key.is_a?(JWK::KeyBase)
          validate_jwk_algorithms!(key, algorithm, EncodeError)

          return key
        end

        SignerContext.new(jwa: resolve(algorithm), key: key)
      end

      # @api private
      def create_verifiers(algorithms:, keys:, preferred_algorithm:)
        jwks, other_keys = keys.partition { |key| key.is_a?(JWK::KeyBase) }

        validate_jwk_algorithms!(jwks, algorithms, VerificationKeyError)

        jwks + resolve_and_sort(algorithms: algorithms,
                                preferred_algorithm: preferred_algorithm)
               .map { |jwa| VerifierContext.new(jwa: jwa, keys: other_keys) }
      end

      # @api private
      def validate_jwk_algorithms!(jwks, algorithms, error_class)
        algorithms = Array(algorithms).map { |alg| alg.is_a?(SigningAlgorithm) ? alg.alg : alg }

        return if algorithms.empty?

        return if Array(jwks).all? do |jwk|
          algorithms.any? do |alg|
            jwk.jwa.valid_alg?(alg)
          end
        end

        raise error_class, "Provided JWKs do not support one of the specified algorithms: #{algorithms.join(', ')}"
      end
    end
  end
end
