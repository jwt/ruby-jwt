# frozen_string_literal: true

module JWT
  module Claims
    # Context class to contain the data passed to individual claim validators
    #
    # @api private
    VerificationContext = Struct.new(:payload, keyword_init: true)

    # Verifiers to support the ::JWT.decode method
    #
    # @api private
    module DecodeVerifier
      VERIFIERS = {
        verify_expiration: lambda do |options|
          leeway = options[:exp_leeway] || options[:leeway]
          zero_leeway?(leeway) ? default_expiration : Claims::Expiration.new(leeway: leeway)
        end,
        verify_not_before: lambda do |options|
          leeway = options[:nbf_leeway] || options[:leeway]
          zero_leeway?(leeway) ? default_not_before : Claims::NotBefore.new(leeway: leeway)
        end,
        verify_iss: ->(options) { build_expected_verifier(options, :iss) { |expected| Claims::Issuer.new(issuers: expected) } },
        verify_iat: ->(options) { Claims::IssuedAt.new(leeway: options[:verify_iat].is_a?(Hash) ? options[:verify_iat][:leeway] : nil) },
        verify_jti: ->(options) { Claims::JwtId.new(validator: options[:verify_jti]) },
        verify_aud: ->(options) { build_expected_verifier(options, :aud) { |expected| Claims::Audience.new(expected_audience: expected) } },
        verify_sub: ->(options) { build_expected_verifier(options, :sub) { |expected| Claims::Subject.new(expected_subject: expected) } },
        required_claims: ->(options) { Claims::Required.new(required_claims: options[:required_claims]) }
      }.freeze

      private_constant(:VERIFIERS)

      class << self
        # @api private
        def verify!(payload, options)
          context = nil
          VERIFIERS.each do |key, verifier_builder|
            next unless options[key]

            verifier = verifier_builder.call(options)
            next unless verifier

            context ||= VerificationContext.new(payload: payload)
            verifier.verify!(context: context)
          end
          nil
        end

        private

        # ::Numeric, because Numeric is JWT::Claims::Numeric in here
        def zero_leeway?(leeway)
          leeway.nil? || (leeway.is_a?(::Numeric) && leeway.zero?)
        end

        def default_expiration
          @default_expiration ||= Claims::Expiration.new(leeway: 0).freeze
        end

        def default_not_before
          @default_not_before ||= Claims::NotBefore.new(leeway: 0).freeze
        end

        def build_expected_verifier(options, claim)
          unless options.key?(claim)
            Deprecations.warning("verify_#{claim} is enabled without the #{claim} option, so the #{claim} claim is not checked. " \
                                 "Pass the expected #{claim}, or set verify_#{claim} to false. This will raise in the next major version of ruby-jwt.")
            return nil
          end

          # false must become nil, or it matches a false claim (and "false" for sub)
          yield(options[claim] || nil)
        end
      end
    end
  end
end
