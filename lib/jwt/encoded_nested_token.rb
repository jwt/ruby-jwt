# frozen_string_literal: true

module JWT
  # Inspects and verifies an encoded JWT one layer at a time, outermost first.
  class EncodedNestedToken
    MAX_DEPTH = 10
    LAYER_COUNT_MISMATCH = 'JWT layer count does not match the number of key configurations'
    private_constant :MAX_DEPTH, :LAYER_COUNT_MISMATCH

    # @return [Array<JWT::EncodedToken>, nil] layers after successful signature verification.
    attr_reader :tokens

    def initialize(jwt)
      @outer = EncodedToken.new(jwt)
    end

    def nested?
      nested_layer?(@outer)
    end

    def inner_token
      decode_inner(@outer) if nested?
    end

    # Returns the layers for inspection without verifying their signatures or claims.
    def unwrap_all(max_depth: MAX_DEPTH)
      validate_depth!(max_depth)
      layers = [@outer]
      layers << next_layer(layers, max_depth) while nested_layer?(layers.last)
      layers
    end

    # Verifies signatures of all nested levels and the claims of the innermost token.
    #
    # @param max_depth [Integer] maximum number of layers, including the innermost JWT.
    # @param keys [Array<Hash>] key configuration per nesting level (outermost to innermost).
    # @param claims [Array<Symbol>, Hash, nil] claim verification options for the innermost token.
    #   The crit header is checked on every layer, with the `known_crit` option if it is given, because each layer has its own crit header.
    # @return [Array<JWT::EncodedToken>] verified tokens from outermost to innermost.
    def verify!(keys:, claims: nil, max_depth: MAX_DEPTH)
      verify_signatures!(keys: keys, max_depth: max_depth)
      verify_claims!(claims: claims)
    end

    # Verifies signatures of all nested levels.
    #
    # @param max_depth [Integer] maximum number of layers, including the innermost JWT.
    # @param keys [Array<Hash>] key configuration per nesting level (outermost to innermost).
    # @return [Array<JWT::EncodedToken>] verified tokens from outermost to innermost.
    def verify_signatures!(keys:, max_depth: MAX_DEPTH)
      @tokens = nil
      raise ArgumentError, 'keys must be an Array of per-layer configurations' unless keys.is_a?(Array)
      raise JWT::MalformedTokenError, LAYER_COUNT_MISMATCH if keys.empty?

      validate_depth!(max_depth)
      layers = [@outer]
      keys.each do |config|
        token = layers.last
        raise ArgumentError, 'Each key configuration must be a Hash' unless config.is_a?(Hash)

        verify_layer!(token, **config)
        nested = nested_layer?(token)
        raise JWT::MalformedTokenError, LAYER_COUNT_MISMATCH unless nested == (layers.size < keys.size)

        layers << next_layer(layers, max_depth) if nested
      end
      @tokens = layers
    end

    # Verifies claims of the innermost token after signatures have been verified.
    #
    # @param claims [Array<Symbol>, Hash, nil] claim verification options for the innermost token.
    #   The crit header is checked on every layer, with the `known_crit` option if it is given, because each layer has its own crit header.
    # @return [Array<JWT::EncodedToken>] verified tokens from outermost to innermost.
    def verify_claims!(claims: nil)
      raise JWT::TokenError, 'Verify nested token signatures before verifying claims' unless tokens

      verify_outer_crit!(claims)
      innermost_token = tokens.last
      claims.is_a?(Array) ? innermost_token.verify_claims!(*claims) : innermost_token.verify_claims!(claims)
      tokens
    end

    private

    def verify_layer!(token, algorithm:, **options)
      unsigned = Array(algorithm).any? { |alg| JWA.resolve(alg).is_a?(JWA::None) }
      raise JWT::IncorrectAlgorithm, 'Nested JWT verification requires a signing algorithm' if unsigned

      token.verify_signature!(algorithm: algorithm, **options)
    end

    # Like a failed claim check on a single token, a failed check on an outer layer
    # leaves the innermost token's claims unverified.
    def verify_outer_crit!(claims)
      known_crits = known_crit_options(claims).map do |option|
        Claims::KnownCrit.new(known_crits: option.is_a?(Hash) ? option[:known_crit] : nil)
      end
      tokens[0...-1].each do |token|
        known_crits.each { |known_crit| known_crit.verify!(context: token) }
      end
    rescue StandardError
      tokens.last.reset_claims_verification!
      raise
    end

    def known_crit_options(claims)
      options = (claims.is_a?(Array) ? claims : [claims]).select do |option|
        option == :known_crit || (option.is_a?(Hash) && option.key?(:known_crit))
      end
      options.empty? ? [:known_crit] : options
    end

    def validate_depth!(max_depth)
      raise ArgumentError, 'max_depth must be a positive Integer' unless max_depth.is_a?(Integer) && max_depth.positive?
    end

    def next_layer(layers, max_depth)
      raise JWT::MalformedTokenError, "Nested JWT exceeds maximum depth of #{max_depth}" if layers.size >= max_depth

      decode_inner(layers.last)
    end

    def nested_layer?(token)
      cty = token.header['cty']
      cty.is_a?(String) && (cty.casecmp('JWT')&.zero? || cty.casecmp('application/jwt')&.zero?)
    end

    def decode_inner(token)
      payload = token.encoded_payload
      raise JWT::MalformedTokenError, 'Encoded payload is empty' if payload.nil? || payload.empty?
      raise JWT::MalformedTokenError, 'Nested JWT payload must be base64url-encoded' if token.header['b64'] == false

      EncodedToken.new(::JWT::Base64.url_decode(payload))
    end
  end
end
