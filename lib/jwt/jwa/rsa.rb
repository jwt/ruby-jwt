# frozen_string_literal: true

module JWT
  module JWA
    # Implementation of the RSA family of algorithms
    class Rsa
      include JWT::JWA::SigningAlgorithm

      def initialize(alg)
        @alg = alg
        @digest = alg.sub('RS', 'SHA')
      end

      def sign(data:, signing_key:)
        raise_sign_error!("The given key is a #{signing_key.class}. It has to be an OpenSSL::PKey::RSA instance") unless signing_key.is_a?(OpenSSL::PKey::RSA)
        raise_sign_error!('The given key is not a private key') unless signing_key.private?
        raise_sign_error!("The key length must be greater than or equal to #{min_key_bits} bits") if signing_key.n.num_bits < min_key_bits

        signing_key.sign(OpenSSL::Digest.new(digest), data)
      rescue OpenSSL::PKey::PKeyError => e
        raise_sign_error!("Signing failed: #{e.message}")
      end

      def verify(data:, signature:, verification_key:)
        raise_verify_error!("The given key is a #{verification_key.class}. It has to be an OpenSSL::PKey::RSA instance") unless verification_key.is_a?(::OpenSSL::PKey::RSA)
        # RFC 8017 section 8.2.2: the signature is exactly as long as the modulus.
        return false unless signature.bytesize == verification_key.n.num_bytes

        verification_key.verify(OpenSSL::Digest.new(digest), signature, data).tap do |valid|
          Deprecations.warning(short_key_warning) if valid && verification_key.n.num_bits < min_key_bits
        end
      rescue OpenSSL::PKey::PKeyError
        raise JWT::VerificationError, 'Signature verification raised'
      end

      register_algorithm(new('RS256'))
      register_algorithm(new('RS384'))
      register_algorithm(new('RS512'))

      private

      attr_reader :digest

      def min_key_bits
        JWT.configuration.rsa_min_key_bits
      end

      def short_key_warning
        "Verifying with RSA keys shorter than #{min_key_bits} bits is deprecated and will be rejected in the next major version of ruby-jwt."
      end
    end
  end
end
