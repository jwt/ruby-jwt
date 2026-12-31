# frozen_string_literal: true

module JWT
  class EncodedToken
    # @private
    # Handles segment decoding and parsing.
    class SegmentParser
      def initialize(strict_base64url: false)
        @strict_base64url = strict_base64url
      end

      def decode(segment)
        ::JWT::Base64.url_decode(segment || '', strict: @strict_base64url)
      end

      def parse_and_decode(segment)
        parse(decode(segment))
      end

      def parse_unencoded(segment)
        parse(segment || '')
      end

      def parse(segment)
        JWT::JSON.parse(segment)
      rescue ::JSON::ParserError
        raise JWT::MalformedTokenError, 'Invalid segment encoding'
      end
    end
  end
end
