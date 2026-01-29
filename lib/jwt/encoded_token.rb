# frozen_string_literal: true

require_relative 'encoded_token/claims_context'

module JWT
  # Represents an encoded JWT token
  #
  # Processing an encoded and signed token:
  #
  #   token = JWT::Token.new(payload: {pay: 'load'})
  #   token.sign!(algorithm: 'HS256', key: 'secret')
  #
  #   encoded_token = JWT::EncodedToken.new(token.jwt)
  #   encoded_token.verify_signature!(algorithm: 'HS256', key: 'secret')
  #   encoded_token.payload # => {'pay' => 'load'}
  class EncodedToken
    DEFAULT_CLAIMS = [:exp].freeze

    private_constant(:DEFAULT_CLAIMS)

    # Returns the original token provided to the class.
    # @return [String] The JWT token.
    attr_reader :jwt

    # Initializes a new EncodedToken instance.
    #
    # @param jwt [String] the encoded JWT token.
    # @raise [ArgumentError] if the provided JWT is not a String.
    def initialize(jwt)
      raise ArgumentError, 'Provided JWT must be a String' unless jwt.is_a?(String)

      @jwt = jwt
      @signature_verified = false
      @claims_verified    = false

      @encoded_header, @encoded_payload, @encoded_signature = jwt.split('.')
    end

    # Returns the decoded signature of the JWT token.
    #
    # @return [String] the decoded signature.
    def signature
      @signature ||= ::JWT::Base64.url_decode(encoded_signature || '')
    end

    # Returns the encoded signature of the JWT token.
    #
    # @return [String] the encoded signature.
    attr_reader :encoded_signature

    # Returns the decoded header of the JWT token.
    #
    # @return [Hash] the header.
    # @raise [JWT::MalformedTokenError] if the header is not a JSON object.
    def header
      @header ||= parse_and_decode(@encoded_header).tap do |decoded_header|
        raise JWT::MalformedTokenError, 'Token header not a JSON object' unless decoded_header.is_a?(Hash)
      end
    end

    # Returns the encoded header of the JWT token.
    #
    # @return [String] the encoded header.
    attr_reader :encoded_header

    # Returns the payload of the JWT token. Access requires the signature and claims to have been verified.
    #
    # @return [Hash] the payload.
    # @raise [JWT::TokenError] if the signature has not been verified.
    def payload
      raise JWT::TokenError, 'Verify the token signature before accessing the payload' unless @signature_verified
      raise JWT::TokenError, 'Verify the token claims before accessing the payload' unless @claims_verified

      decoded_payload
    end

    # Returns the payload of the JWT token without requiring the signature to have been verified.
    # @return [Hash] the payload.
    def unverified_payload
      decoded_payload
    end

    # Returns the encoded payload of the JWT token.
    #
    # @return [String] the encoded payload.
    attr_reader :encoded_payload

    # Sets the encoded payload of the JWT token.
    #
    # Resets the verification state, requiring the token to be verified again.
    #
    # @param encoded_payload [String] the encoded payload.
    def encoded_payload=(encoded_payload)
      @encoded_payload = encoded_payload
      @decoded_payload = nil
      @signature_verified = @claims_verified = false
    end

    # Returns the signing input of the JWT token.
    #
    # @return [String] the signing input.
    def signing_input
      [encoded_header, encoded_payload].join('.')
    end

    # Verifies the token signature and claims.
    # By default it verifies the 'exp' claim.
    #
    # @example
    #  encoded_token.verify!(signature: { algorithm: 'HS256', key: 'secret' }, claims: [:exp])
    #
    # @param signature [Hash] the parameters for signature verification (see {#verify_signature!}).
    # @param claims [Array<Symbol>, Hash] the claims to verify (see {#verify_claims!}).
    # @return [nil]
    # @raise [JWT::Error] if the signature or claim verification fails.
    def verify!(signature:, claims: nil)
      verify_signature!(**signature)
      claims.is_a?(Array) ? verify_claims!(*claims) : verify_claims!(claims)
      nil
    end

    # Verifies the token signature and claims.
    # By default it verifies the 'exp' claim.

    # @param signature [Hash] the parameters for signature verification (see {#verify_signature!}).
    # @param claims [Array<Symbol>, Hash] the claims to verify (see {#verify_claims!}).
    # @return [Boolean] true if the signature and claims are valid, false otherwise.
    # @raise [JWT::MalformedTokenError] if the token is structurally invalid.
    def valid?(signature:, claims: nil)
      valid_signature?(**signature) &&
        (claims.is_a?(Array) ? valid_claims?(*claims) : valid_claims?(claims))
    end

    # Verifies the signature of the JWT token.
    #
    # @param algorithm [String, Array<String>, Object, Array<Object>] the algorithm(s) to use for verification.
    # @param key [String, Array<String>] the key(s) to use for verification.
    # @param key_finder [#call] an object responding to `call` to find the key for verification.
    # @return [nil]
    # @raise [JWT::VerificationError] if the signature verification fails.
    # @raise [JWT::MalformedTokenError] if the token is structurally invalid.
    # @raise [ArgumentError] if neither key nor key_finder is provided, or if both are provided.
    def verify_signature!(algorithm:, key: nil, key_finder: nil)
      return if valid_signature?(algorithm: algorithm, key: key, key_finder: key_finder)

      raise JWT::VerificationError, 'Signature verification failed'
    end

    # Checks if the signature of the JWT token is valid.
    #
    # @param algorithm [String, Array<String>, Object, Array<Object>] the algorithm(s) to use for verification.
    # @param key [String, Array<String>, JWT::JWK::KeyBase, Array<JWT::JWK::KeyBase>] the key(s) to use for verification.
    # @param key_finder [#call] an object responding to `call` to find the key for verification.
    #   Not called if the token's algorithm is not among the given algorithms, in which case the
    #   signature is not valid. The token's alg header is not compared when a key is given directly.
    # @return [Boolean] true if the signature is valid, false otherwise.
    # @raise [JWT::MalformedTokenError] if the token is structurally invalid.
    def valid_signature?(algorithm: nil, key: nil, key_finder: nil)
      raise ArgumentError, 'Provide either key or key_finder, not both or neither' if key.nil? == key_finder.nil?

      @signature_verified = false
      validate_segment_count!
      return false if key_finder && !algorithm_allowed?(algorithm)

      keys      = Array(key || key_finder.call(self))
      verifiers = JWA.create_verifiers(algorithms: algorithm, keys: keys, preferred_algorithm: header['alg'])

      raise JWT::VerificationError, 'No algorithm provided' if verifiers.empty?

      valid = verifiers.any? do |jwa|
        jwa.verify(data: signing_input, signature: signature)
      end
      valid.tap { |verified| @signature_verified = verified }
    end

    # Verifies the claims of the token.
    # @param options [Array<Symbol>, Hash] the claims to verify. By default, it checks the 'exp' claim.
    # @raise [JWT::ClaimValidationError] if the claims are invalid.
    # @raise [JWT::MalformedTokenError] if the payload cannot be decoded, which happens before any claim is validated.
    def verify_claims!(*options)
      Claims::Verifier.verify!(ClaimsContext.new(self), *claims_options(options)).tap do
        @claims_verified = true
      end
    rescue StandardError
      @claims_verified = false
      raise
    end

    # Returns the errors of the claims of the token.
    # @param options [Array<Symbol>, Hash] the claims to verify. By default, it checks the 'exp' claim.
    # @return [Array<Symbol>] the errors of the claims.
    def claim_errors(*options)
      Claims::Verifier.errors(ClaimsContext.new(self), *claims_options(options))
    end

    # Returns whether the claims of the token are valid.
    # @param options [Array<Symbol>, Hash] the claims to verify. By default, it checks the 'exp' claim.
    # @return [Boolean] whether the claims are valid.
    def valid_claims?(*options)
      claim_errors(*claims_options(options)).empty?.tap { |verified| @claims_verified = verified }
    end

    alias to_s jwt

    # Checks if this token is a Nested JWT.
    # A token is considered nested if it has a `cty` header with value "JWT" (case-insensitive).
    #
    # @return [Boolean] true if this is a Nested JWT, false otherwise
    #
    # @example
    #   token = JWT::EncodedToken.new(nested_jwt_string)
    #   token.nested? # => true
    #
    # @see https://datatracker.ietf.org/doc/html/rfc7519#section-5.2 RFC 7519 Section 5.2
    def nested?
      cty = header['cty']
      cty&.upcase == 'JWT'
    end

    # Returns the inner token if this is a Nested JWT.
    # The inner token is created from the payload of this token.
    #
    # @return [JWT::EncodedToken, nil] the inner token if nested, nil otherwise
    #
    # @example
    #   outer_token = JWT::EncodedToken.new(nested_jwt_string)
    #   inner_token = outer_token.inner_token
    #   inner_token.header # => { 'alg' => 'HS256' }
    def inner_token
      return nil unless nested?

      EncodedToken.new(unverified_payload)
    end

    # Unwraps all nesting levels and returns an array of tokens.
    # The array is ordered from outermost to innermost token.
    #
    # @return [Array<JWT::EncodedToken>] array of all tokens from outer to inner
    #
    # @example
    #   token = JWT::EncodedToken.new(deeply_nested_jwt)
    #   all_tokens = token.unwrap_all
    #   all_tokens.first # => outermost token
    #   all_tokens.last  # => innermost token
    def unwrap_all
      tokens = [self]
      current = self

      while current.nested?
        current = current.inner_token
        tokens << current
      end

      tokens
    end

    private

    def validate_segment_count!
      raise JWT::MalformedTokenError, 'Too many segments' if jwt.count('.') > 2
    end

    # An empty list leaves the choice of algorithm to the JWKs given by the key finder.
    # An unknown algorithm is a configuration error that the verifier reports.
    def algorithm_allowed?(algorithms)
      algorithms = Array(algorithms).map { |algorithm| JWA.resolve(algorithm) }

      algorithms.empty? || algorithms.any? { |algorithm| algorithm == JWA::Unsupported || algorithm.valid_alg?(header['alg']) }
    end

    def claims_options(options)
      return DEFAULT_CLAIMS if options.first.nil?

      options
    end

    def decode_payload
      raise JWT::MalformedTokenError, 'Encoded payload is empty' if encoded_payload == ''

      if unencoded_payload?
        Claims::Verifier.verify!(ClaimsContext.new(self), crit: ['b64'])
        return parse(encoded_payload)
      end

      parse_and_decode(encoded_payload)
    end

    def unencoded_payload?
      header['b64'] == false
    end

    def parse_and_decode(segment)
      parse(::JWT::Base64.url_decode(segment || ''))
    end

    def parse(segment)
      JWT::JSON.parse(segment)
    rescue ::JSON::ParserError
      raise JWT::MalformedTokenError, 'Invalid segment encoding'
    end

    def decoded_payload
      @decoded_payload ||= decode_payload
    end
  end
end
