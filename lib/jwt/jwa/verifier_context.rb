# frozen_string_literal: true

module JWT
  module JWA
    # @api private
    class VerifierContext
      attr_reader :jwa

      def initialize(jwa:, keys:)
        @jwa = jwa
        @keys = Array(keys)
      end

      def verify(data:, signature:)
        return !!@jwa.verify(data: data, signature: signature, verification_key: @keys[0]) if @keys.size == 1

        first_error = nil
        verified = @keys.any? do |key|
          @jwa.verify(data: data, signature: signature, verification_key: key)
        rescue VerificationError, IncorrectAlgorithm => e
          first_error ||= e
          false
        end
        raise first_error if !verified && first_error

        verified
      end
    end
  end
end
