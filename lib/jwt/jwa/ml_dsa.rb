# frozen_string_literal: true

module JWT
  module JWA
    # ML-DSA signing algorithm (RFC 9964)
    class MlDsa
      include JWT::JWA::SigningAlgorithm

      # The algorithm identifiers used in X.509 and PKCS #8 (RFC 9881), and
      # the key and signature sizes in bytes (FIPS 204 table 2)
      #
      # @api private
      PARAMETERS = {
        'ML-DSA-44' => { oid: '2.16.840.1.101.3.4.3.17', public_key_size: 1312, signature_size: 2420 }.freeze,
        'ML-DSA-65' => { oid: '2.16.840.1.101.3.4.3.18', public_key_size: 1952, signature_size: 3309 }.freeze,
        'ML-DSA-87' => { oid: '2.16.840.1.101.3.4.3.19', public_key_size: 2592, signature_size: 4627 }.freeze
      }.freeze

      # The size in bytes of the seed that a private key is generated from
      #
      # @api private
      SEED_SIZE = 32

      def initialize(alg)
        @alg = alg
        @signature_size = PARAMETERS.fetch(alg)[:signature_size]
      end

      def sign(data:, signing_key:)
        key_algorithm = self.class.key_algorithm(signing_key)
        raise_sign_error!("The given key is a #{signing_key.class}. It has to be an ML-DSA OpenSSL::PKey::PKey instance") unless key_algorithm
        raise_sign_error!("payload algorithm is #{alg} but #{key_algorithm} signing key was provided") if alg != key_algorithm

        # RFC 9964 section 5: pure ML-DSA (not HashML-DSA) with an empty context
        # string, which is what OpenSSL does when we don't give it a digest.
        signing_key.sign(nil, data)
      rescue OpenSSL::PKey::PKeyError => e
        # The only way to tell if a generic OpenSSL::PKey::PKey is private is
        # to serialize the private key, so we only check after signing fails
        raise_sign_error!('The given key is not a private key') unless self.class.private_key?(signing_key)

        raise_sign_error!("Signing failed: #{e.message}")
      end

      def verify(data:, signature:, verification_key:)
        key_algorithm = self.class.key_algorithm(verification_key)
        raise_verify_error!("The given key is a #{verification_key.class}. It has to be an ML-DSA OpenSSL::PKey::PKey instance") unless key_algorithm
        raise IncorrectAlgorithm, "payload algorithm is #{alg} but #{key_algorithm} verification key was provided" if alg != key_algorithm
        # FIPS 204 table 2: the signature size is fixed by the parameter set
        return false unless signature.bytesize == signature_size

        verification_key.verify(nil, signature, data)
      rescue OpenSSL::PKey::PKeyError
        raise JWT::VerificationError, 'Signature verification raised'
      end

      PARAMETERS.each_key do |alg|
        register_algorithm(new(alg))
      end

      class << self
        # Whether the OpenSSL library we're linked against has ML-DSA
        #
        # @api private
        def supported?
          return @supported if defined?(@supported)

          @supported = begin
            OpenSSL::PKey.generate_key('ML-DSA-44')
            true
          rescue StandardError
            false
          end
        end

        # ML-DSA keys are plain OpenSSL::PKey::PKey instances, so the only way
        # to tell the parameter set is the algorithm identifier in the encoded key.
        #
        # @api private
        def key_algorithm(key)
          return unless key.is_a?(::OpenSSL::PKey::PKey) && key.respond_to?(:public_to_der)

          oid = OpenSSL::ASN1.decode(key.public_to_der).value.first.value.first.oid
          PARAMETERS.each_key.find { |alg| PARAMETERS[alg][:oid] == oid }
        rescue OpenSSL::PKey::PKeyError, OpenSSL::ASN1::ASN1Error
          nil
        end

        # @api private
        def private_key?(key)
          key.private_to_der
          true
        rescue OpenSSL::PKey::PKeyError
          false
        end

        # The raw public key (the output of pkEncode in FIPS 204)
        #
        # OpenSSL::PKey::PKey#raw_public_key would give us the same bytes, but
        # it needs the openssl gem 3.2, and ML-DSA already works with 3.1 (which
        # is what Ruby 3.2 comes with).
        #
        # @api private
        def public_key_bytes(key)
          OpenSSL::ASN1.decode(key.public_to_der).value.last.value
        end

        # The seed of a private key, or nil if OpenSSL doesn't have it (which
        # happens when the key was read from a format that only has the
        # expanded key).
        #
        # The openssl gem can't ask a key for its seed yet, so we have to find
        # it in the PKCS #8 encoding.  Once a release has
        # OpenSSL::PKey::PKey#get_param, get_param('seed') can replace this.
        #
        # RFC 9881 section 6: the private key is one of
        #
        #   ML-DSA-PrivateKey ::= CHOICE {
        #     seed [0] OCTET STRING (SIZE (32)),
        #     expandedKey OCTET STRING,
        #     both SEQUENCE {
        #       seed OCTET STRING (SIZE (32)),
        #       expandedKey OCTET STRING
        #     }
        #   }
        #
        # OpenSSL writes both by default, and the expanded key when it doesn't
        # have the seed.  But ml-dsa.output_formats in openssl.cnf can make it
        # write any of the three, and we can't override that from here.
        #
        # @api private
        def seed(key)
          # RFC 5958 section 2: the PKCS #8 encoding is
          #
          #   OneAsymmetricKey ::= SEQUENCE {
          #     version Version,                                    -- value[0]
          #     privateKeyAlgorithm PrivateKeyAlgorithmIdentifier,  -- value[1]
          #     privateKey OCTET STRING,                            -- value[2]
          #     attributes [0] Attributes OPTIONAL,                 -- value[3..]
          #     publicKey [1] PublicKey OPTIONAL
          #   }
          encoded = OpenSSL::ASN1.decode(key.private_to_der).value[2].value
          # ml-dsa.output_formats can also ask for the seed or the expanded
          # key without the ASN.1 around it.  All the other formats are longer
          # than the seed, so the length tells us when it's the bare seed, and
          # the bare expanded key doesn't decode.
          return encoded if encoded.bytesize == SEED_SIZE

          seed = seed_from_asn1(OpenSSL::ASN1.decode(encoded))
          seed if seed.is_a?(String) && seed.bytesize == SEED_SIZE
        rescue OpenSSL::PKey::PKeyError, OpenSSL::ASN1::ASN1Error
          nil
        end

        # @api private
        def create_public_key(alg, public_key)
          sequence = OpenSSL::ASN1::Sequence([
                                               OpenSSL::ASN1::Sequence([OpenSSL::ASN1::ObjectId(PARAMETERS.fetch(alg)[:oid])]),
                                               OpenSSL::ASN1::BitString(public_key)
                                             ])
          OpenSSL::PKey.read(sequence.to_der)
        end

        # OpenSSL::PKey doesn't have a way to create a key from the raw seed,
        # so we give it the PKCS #8 encoding with only the seed
        #
        # @api private
        def create_private_key(alg, seed)
          sequence = OpenSSL::ASN1::Sequence([
                                               OpenSSL::ASN1::Integer(0),
                                               OpenSSL::ASN1::Sequence([OpenSSL::ASN1::ObjectId(PARAMETERS.fetch(alg)[:oid])]),
                                               OpenSSL::ASN1::OctetString(OpenSSL::ASN1::OctetString(seed, 0, :IMPLICIT).to_der)
                                             ])
          OpenSSL::PKey.read(sequence.to_der)
        end

        private

        def seed_from_asn1(private_key)
          if private_key.is_a?(OpenSSL::ASN1::Sequence)
            private_key.value.first&.value
          elsif private_key.tag_class == :CONTEXT_SPECIFIC && private_key.tag.zero?
            private_key.value
          end
        end
      end

      private

      attr_reader :signature_size
    end
  end
end
