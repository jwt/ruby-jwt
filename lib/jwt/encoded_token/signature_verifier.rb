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
        validate_segment_count!
        return false if key_finder && !algorithm_allowed?(algorithm)

        keys = Array(key || key_finder.call(@token))
        verifiers = JWA.create_verifiers(algorithms: algorithm, keys: keys, preferred_algorithm: @token.header['alg'])

        raise JWT::VerificationError, 'No algorithm provided' if verifiers.empty?

        verified_by_any?(verifiers)
      end

      private

      def validate_segment_count!
        dots = @token.jwt.count('.')
        raise JWT::MalformedTokenError, 'Too many segments' if dots > 2
        raise JWT::MalformedTokenError, 'Not enough segments' if dots < 1
      end

      # An empty list leaves the choice of algorithm to the JWKs given by the key finder.
      # An unknown algorithm is a configuration error that the verifier reports.
      def algorithm_allowed?(algorithms)
        algorithms = Array(algorithms).map { |algorithm| JWA.resolve(algorithm) }

        algorithms.empty? || algorithms.any? { |algorithm| algorithm == JWA::Unsupported || algorithm.valid_alg?(@token.header['alg']) }
      end

      def verified_by_any?(verifiers)
        verifier = verifiers.find do |verifier_candidate|
          next false unless verifier_usable?(verifier_candidate)

          verifier_candidate.verify(data: @token.signing_input, signature: @token.signature)
        end
        warn_about_alg_case(verifier.jwa) if verifier
        !verifier.nil?
      end

      def verifier_usable?(verifier)
        return true unless verifier.jwa.is_a?(JWA::None)

        verifier.jwa.valid_alg?(@token.header['alg'])
      end

      def warn_about_alg_case(jwa)
        alg = @token.header['alg']
        return unless alg.is_a?(String) && jwa.alg.is_a?(String) && jwa.alg != alg && jwa.alg.casecmp(alg)&.zero?

        Deprecations.warning("The alg header #{alg} only matches #{jwa.alg} when the case is ignored. Algorithm names are case-sensitive, " \
                             'and such tokens will be rejected in the next major version of ruby-jwt.')
      end
    end
  end
end
