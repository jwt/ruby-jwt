# frozen_string_literal: true

module JWT
  module JWA
    # Implementation of the RSASSA-PSS family of algorithms
    class Ps
      include JWT::JWA::SigningAlgorithm

      def initialize(alg)
        @alg = alg
        @digest_algorithm = alg.sub('PS', 'sha')
      end

      def sign(data:, signing_key:)
        raise_sign_error!("The given key is a #{signing_key.class}. It has to be an OpenSSL::PKey::RSA instance.") unless signing_key.is_a?(::OpenSSL::PKey::RSA)
        raise_sign_error!('The given key is not a private key') unless signing_key.private?
        raise_sign_error!("The key length must be greater than or equal to #{min_key_bits} bits") if signing_key.n.num_bits < min_key_bits

        signing_key.sign_pss(digest_algorithm, data, salt_length: :digest, mgf1_hash: digest_algorithm)
      rescue OpenSSL::PKey::PKeyError => e
        raise_sign_error!("Signing failed: #{e.message}")
      end

      def verify(data:, signature:, verification_key:)
        raise_verify_error!("The given key is a #{verification_key.class}. It has to be an OpenSSL::PKey::RSA instance") unless verification_key.is_a?(::OpenSSL::PKey::RSA)
        # RFC 8017 section 8.1.2: the signature is exactly as long as the modulus.
        return false unless signature.bytesize == verification_key.n.num_bytes

        verify_pss(verification_key, signature, data).tap do |valid|
          Deprecations.warning(short_key_warning) if valid && verification_key.n.num_bits < min_key_bits
        end
      rescue OpenSSL::PKey::PKeyError
        raise JWT::VerificationError, 'Signature verification raised'
      end

      register_algorithm(new('PS256'))
      register_algorithm(new('PS384'))
      register_algorithm(new('PS512'))

      private

      attr_reader :digest_algorithm

      def min_key_bits
        JWT.configuration.rsa_min_key_bits
      end

      def short_key_warning
        "Verifying with RSA keys shorter than #{min_key_bits} bits is deprecated and will be rejected in the next major version of ruby-jwt."
      end

      def verify_pss(verification_key, signature, data)
        return true if verification_key.verify_pss(digest_algorithm, signature, data, salt_length: :digest, mgf1_hash: digest_algorithm)
        return false unless verification_key.verify_pss(digest_algorithm, signature, data, salt_length: :auto, mgf1_hash: digest_algorithm)

        Deprecations.warning("#{alg} signatures with a salt that is not as long as the hash are deprecated and will be rejected in the next " \
                             'major version of ruby-jwt.')
        true
      end
    end
  end
end
