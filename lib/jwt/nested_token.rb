# frozen_string_literal: true

module JWT
  # Represents a Nested JWT as defined in RFC 7519 Section 5.2, Section 7.1 Step 5, and Appendix A.2.
  #
  # A Nested JWT wraps an existing JWT string as the payload of another signed JWT.
  #
  # @example Creating a Nested JWT
  #   inner_jwt = JWT.encode({ user_id: 123 }, 'inner_secret', 'HS256')
  #   nested = JWT::NestedToken.new(inner_jwt)
  #   nested.sign!(algorithm: 'RS256', key: rsa_private_key)
  #   nested.jwt
  #
  # @see https://datatracker.ietf.org/doc/html/rfc7519#section-5.2 RFC 7519 Section 5.2
  class NestedToken < Token
    # @param jwt [String] the compact JWT to wrap.
    def initialize(jwt)
      raise ArgumentError, 'Provided JWT must be a String' unless jwt.is_a?(String)

      super(payload: jwt, header: { 'cty' => 'JWT' })
    end

    # The payload of an outer JWS is the compact inner JWT itself.
    def encoded_payload
      @encoded_payload ||= ::JWT::Base64.url_encode(payload)
    end

    def sign!(algorithm:, key:, header: {})
      original_header = @header
      unless @signature
        @header = original_header.merge((header || {}).transform_keys(&:to_s)).merge('cty' => 'JWT')
        raise JWT::EncodeError, 'Nested JWT payload must be base64url-encoded' if @header['b64'] == false

        @encoded_header = @signing_input = nil
      end
      super(algorithm: algorithm, key: key)
    ensure
      unless @signature
        @header = original_header
        @encoded_header = @signing_input = nil
      end
    end
  end
end
