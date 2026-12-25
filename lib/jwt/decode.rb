# frozen_string_literal: true

require 'json'
require 'jwt/x5c_key_finder'

module JWT
  # The Decode class is responsible for decoding and verifying JWT tokens.
  class Decode
    # Order is very important - first check for string keys, next for symbols
    ALGORITHM_KEYS = ['algorithm',
                      :algorithm,
                      'algorithms',
                      :algorithms].freeze

    # Converts String option keys to Symbols. A Symbol key wins over the same key given as a String.
    # Only the top-level keys are converted.
    #
    # @param options [Hash] the options given to JWT.decode.
    # @return [Hash] the options with Symbol keys.
    # @api private
    def self.symbolize_keys(options)
      return options unless options.is_a?(Hash) && options.any? { |key, _value| key.is_a?(String) }

      string_keyed, rest = options.partition { |key, _value| key.is_a?(String) }
      string_keyed.to_h.transform_keys(&:to_sym).merge(rest.to_h)
    end

    # Initializes a new Decode instance.
    #
    # @param jwt [String] the JWT to decode.
    # @param key [String, Array<String>] the key(s) to use for verification.
    # @param verify [Boolean] whether to verify the token's signature.
    # @param options [Hash] additional options for decoding and verification. Top-level String keys are treated as Symbols.
    # @param keyfinder [Proc] an optional key finder block to dynamically find the key for verification.
    # @raise [JWT::Error] if decoding or verification fails.
    def initialize(jwt, key, verify, options, &keyfinder)
      raise JWT::MalformedTokenError, 'Nil JSON web token' unless jwt

      @options = self.class.symbolize_keys(options)
      Deprecations.warning('The enforce_hmac_key_length option of JWT.decode is ignored. Set JWT.configuration.decode.enforce_hmac_key_length instead.') if @options.key?(:enforce_hmac_key_length)

      @token = EncodedToken.new(jwt, strict_base64url: @options[:strict_base64url] || false)
      @key = key
      @verify = verify
      @keyfinder = keyfinder
    end

    # Decodes the JWT token and verifies its segments if verification is enabled.
    #
    # @return [Array<Hash>] an array containing the decoded payload and header.
    def decode_segments
      validate_segment_count!
      if @verify
        verify_algo
        set_key
        verify_signature
        verify_known_crit
        Claims::DecodeVerifier.verify!(token.unverified_payload, @options)
      end

      [token.unverified_payload, token.header]
    end

    private

    attr_reader :token

    def verify_signature
      key = none_algorithm? && allowed_and_valid_algorithms.all?(JWA::None) ? '' : @key
      raise JWT::SignatureError, 'No verification key available' unless key

      token.verify_signature!(algorithm: allowed_and_valid_algorithms, key: key)
    end

    def verify_known_crit
      known_crit = @options[:known_crit]
      token.verify_claims!(known_crit: known_crit) if known_crit
    end

    def verify_algo
      raise JWT::IncorrectAlgorithm, 'An algorithm must be specified' if allowed_algorithms.empty?
      raise JWT::IncorrectAlgorithm, 'Token is missing alg header' unless alg_in_header
      raise JWT::IncorrectAlgorithm, 'Expected a different algorithm' if allowed_and_valid_algorithms.empty?
    end

    def set_key
      @key = find_key(&@keyfinder) if @keyfinder
      if @options[:jwks]
        @key = ::JWT::JWK::KeyFinder.new(
          jwks: @options[:jwks],
          allow_nil_kid: @options[:allow_nil_kid],
          key_fields: @options[:key_fields]
        ).call(token)
      end

      return unless (x5c_options = @options[:x5c])

      @key = X5cKeyFinder.new(x5c_options[:root_certificates], x5c_options[:crls]).from(token.header['x5c'])
    end

    def allowed_and_valid_algorithms
      @allowed_and_valid_algorithms ||= if allowed_algorithms.size == 1
                                          allowed_algorithms[0].valid_alg?(alg_in_header) ? allowed_algorithms : []
                                        else
                                          allowed_algorithms.select { |alg| alg.valid_alg?(alg_in_header) }
                                        end
    end

    def allowed_algorithms
      @allowed_algorithms ||= resolve_allowed_algorithms
    end

    def resolve_allowed_algorithms
      alg = @options[:algorithm] || @options[:algorithms]
      return [] unless alg
      return [JWA.resolve(alg)] if alg.is_a?(String) || alg.is_a?(Symbol) || alg.is_a?(JWA::SigningAlgorithm)

      Array(alg).map { |a| JWA.resolve(a) }
    end

    def find_key(&keyfinder)
      key = (keyfinder.arity == 2 ? yield(token.header, token.unverified_payload) : yield(token.header))
      # key can be of type [string, nil, OpenSSL::PKey, Array]
      return key if key && !Array(key).empty?

      raise JWT::SignatureError, 'No verification key available'
    end

    def validate_segment_count!
      segment_count = token.jwt.count('.') + 1
      return if segment_count == 3
      return if !@verify && segment_count == 2 # If no verifying required, the signature is not needed
      return if segment_count == 2 && none_algorithm?

      raise JWT::MalformedTokenError, 'Not enough or too many segments'
    end

    def none_algorithm?
      alg_in_header == 'none'
    end

    def alg_in_header
      token.header['alg']
    end
  end
end
