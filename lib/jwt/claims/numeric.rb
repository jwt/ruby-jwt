# frozen_string_literal: true

module JWT
  module Claims
    # The Numeric class is responsible for validating numeric claims in a JWT token.
    # The numeric claims are: exp, iat and nbf
    class Numeric
      # List of numeric claims that can be validated.
      NUMERIC_CLAIM_KEYS = [
        [:exp, 'exp'].freeze,
        [:iat, 'iat'].freeze,
        [:nbf, 'nbf'].freeze
      ].freeze

      private_constant(:NUMERIC_CLAIM_KEYS)

      # Verifies the numeric claims in the JWT context.
      #
      # @param context [Object] the context containing the JWT payload.
      # @raise [JWT::InvalidClaimError] if any numeric claim is invalid.
      # @return [nil]
      def verify!(context:)
        validate_numeric_claims(context.payload)
      end

      private

      def validate_numeric_claims(payload)
        return unless payload.is_a?(Hash)

        NUMERIC_CLAIM_KEYS.each do |sym_key, str_key|
          validate_key(payload, sym_key, sym_key) if payload.key?(sym_key)
          validate_key(payload, sym_key, str_key) if payload.key?(str_key)
        end
      end

      def validate_key(payload, claim, key)
        value = payload[key]
        raise InvalidPayload, "#{claim} claim must be a Numeric value but it is a #{value.class}" unless value.is_a?(::Numeric)
        raise InvalidPayload, "#{claim} claim must be a finite Numeric value" unless value.finite?
      end
    end
  end
end
