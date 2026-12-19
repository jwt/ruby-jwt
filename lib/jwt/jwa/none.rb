# frozen_string_literal: true

module JWT
  module JWA
    # Implementation of the none algorithm
    class None
      include JWT::JWA::SigningAlgorithm

      def initialize
        @alg = 'none'
      end

      def sign(*)
        ''
      end

      def verify(data:, signature:, verification_key:) # rubocop:disable Lint/UnusedMethodArgument
        signature == ''
      end

      register_algorithm(new)
    end
  end
end
