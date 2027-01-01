# frozen_string_literal: true

require 'openssl'

require_relative 'jwa/signing_algorithm'
require_relative 'jwa/ecdsa'
require_relative 'jwa/hmac'
require_relative 'jwa/ml_dsa'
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
        resolved = Array(algorithms).map { |alg| resolve(alg) }
        return resolved if resolved.size < 2

        resolved.partition { |alg| alg.valid_alg?(preferred_algorithm) }.flatten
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
        return resolve_verifiers(algorithms, keys, preferred_algorithm) if keys.none?(JWK::KeyBase)

        jwks, other_keys = keys.partition { |key| key.is_a?(JWK::KeyBase) }
        usable_jwks = jwks.select { |jwk| usable_jwk?(jwk, algorithms) }

        if usable_jwks.empty? && other_keys.empty?
          jwks.each(&:jwa) # Raises the JWT::JWKError of a JWK that has no algorithm
          validate_jwk_algorithms!(jwks, algorithms, VerificationKeyError)
        end

        usable_jwks + resolve_verifiers(algorithms, other_keys, preferred_algorithm)
      end

      # @api private
      def validate_jwk_algorithms!(jwks, algorithms, error_class)
        return if Array(jwks).all? { |jwk| jwk_supports_algorithms?(jwk, algorithms) }

        labels = Array(algorithms).map { |alg| (alg.alg if alg.is_a?(SigningAlgorithm)) || alg.to_s }

        raise error_class, "Provided JWKs do not support one of the specified algorithms: #{labels.join(', ')}"
      end

      # A JWK without an algorithm, like an RSA JWK without alg, can't verify a
      # signature, so it is skipped like a JWK for another algorithm.
      #
      # @api private
      def usable_jwk?(jwk, algorithms)
        jwk.jwa
        jwk_supports_algorithms?(jwk, algorithms)
      rescue JWKError
        false
      end

      # @api private
      def jwk_supports_algorithms?(jwk, algorithms)
        names = algorithm_names(algorithms)

        names.empty? || names.any? { |name| jwk.jwa.valid_alg?(name) }
      end

      # @api private
      def algorithm_names(algorithms)
        Array(algorithms).map { |alg| alg.is_a?(SigningAlgorithm) ? alg.alg : alg.to_s }
      end

      private

      def resolve_verifiers(algorithms, keys, preferred_algorithm)
        resolve_and_sort(algorithms: algorithms, preferred_algorithm: preferred_algorithm)
          .map { |jwa| VerifierContext.new(jwa: jwa, keys: keys) }
      end
    end
  end
end
