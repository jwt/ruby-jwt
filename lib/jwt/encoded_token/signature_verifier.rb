# frozen_string_literal: true

module JWT
  class EncodedToken
    # @private
    # Handles signature verification logic.
    class SignatureVerifier
      def initialize(token)
        @token = token
      end

      def verify(algorithm:, key: nil, key_finder: nil)
        raise ArgumentError, 'Provide either key or key_finder, not both or neither' if key.nil? == key_finder.nil?

        validate_segment_count!
        return false if key_finder && !algorithm_allowed?(algorithm)

        keys = Array(key || key_finder.call(@token))
        verifiers = JWA.create_verifiers(algorithms: algorithm, keys: keys, preferred_algorithm: @token.header['alg'])

        raise JWT::VerificationError, 'No algorithm provided' if verifiers.empty?

        verifiers.any? { |jwa| jwa.verify(data: @token.signing_input, signature: @token.signature) }
      end

      private

      def validate_segment_count!
        raise JWT::MalformedTokenError, 'Too many segments' if @token.jwt.count('.') > 2
      end

      # An empty list leaves the choice of algorithm to the JWKs given by the key finder.
      # An unknown algorithm is a configuration error that the verifier reports.
      def algorithm_allowed?(algorithms)
        algorithms = Array(algorithms).map { |algorithm| JWA.resolve(algorithm) }

        algorithms.empty? || algorithms.any? { |algorithm| algorithm == JWA::Unsupported || algorithm.valid_alg?(@token.header['alg']) }
      end
    end
  end
end
