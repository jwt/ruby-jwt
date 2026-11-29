# frozen_string_literal: true

module JWT
  module Claims
    # Rejects tokens whose crit header lists an extension the application does not understand.
    # @see https://datatracker.ietf.org/doc/html/rfc7515#section-4.1.11 RFC 7515 section 4.1.11
    class KnownCrit
      SUPPORTED_CRITS = ['b64'].freeze
      private_constant(:SUPPORTED_CRITS)

      # Initializes a new KnownCrit instance.
      #
      # @param known_crits [Array<String>] the extensions the application understands, in addition to `b64`.
      def initialize(known_crits:)
        @known_crits = Array(known_crits).map(&:to_s) | SUPPORTED_CRITS
      end

      # Verifies that every extension in the crit header is known.
      #
      # @param context [Object] the context containing the JWT header.
      # @param _args [Hash] additional arguments (not used).
      # @raise [JWT::InvalidCritError] if the crit header is not an array or lists an unknown extension.
      # @return [nil]
      def verify!(context:, **_args)
        crit = context.header['crit']
        return if crit.nil?
        raise(JWT::InvalidCritError, 'Crit header should be an array') unless crit.is_a?(Array)

        unknown = crit - known_crits
        raise(JWT::InvalidCritError, "Crit header contains unknown extensions: #{unknown.join(', ')}") if unknown.any?

        nil
      end

      private

      attr_reader :known_crits
    end
  end
end
