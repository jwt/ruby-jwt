# frozen_string_literal: true

module JWT
  module JWK
    # JWK representation for Algorithm Key Pair (AKP) keys, which RFC 9964
    # uses for ML-DSA
    class AKP < KeyBase
      KTY  = 'AKP'
      KTYS = [KTY, OpenSSL::PKey::PKey, JWT::JWK::AKP].freeze
      AKP_PUBLIC_KEY_ELEMENTS = %i[kty alg pub].freeze
      AKP_PRIVATE_KEY_ELEMENTS = %i[priv].freeze
      AKP_KEY_ELEMENTS = (AKP_PRIVATE_KEY_ELEMENTS + AKP_PUBLIC_KEY_ELEMENTS).freeze

      def initialize(key, params = nil, options = {})
        params ||= {}

        # For backwards compatibility when kid was a String
        params = { kid: params } if params.is_a?(String)

        key_params = extract_key_params(key)

        params = params.transform_keys(&:to_sym)
        check_jwk_params!(key_params, params)

        super(options, key_params.merge(params))

        # Create the key now, so that a key we can't use is rejected on import
        # and not when it's first used
        keypair
      end

      def keypair
        @keypair ||= create_akp_key(self[:alg], self[:pub], self[:priv])
      end

      def private?
        return true if self[:priv]
        return @private if defined?(@private)

        # Checking this serializes the private key, so only do it once
        JWA::MlDsa.private_key?(keypair).tap { |result| @private = result unless frozen? }
      end

      def signing_key
        keypair if private?
      end

      def public_key
        private? ? OpenSSL::PKey.read(keypair.public_to_der) : keypair
      end

      alias verify_key public_key

      def members
        AKP_PUBLIC_KEY_ELEMENTS.each_with_object({}) { |i, h| h[i] = self[i] }
      end

      def export(options = {})
        exported = parameters.clone
        return exported.reject { |k, _| AKP_PRIVATE_KEY_ELEMENTS.include?(k) } unless private? && options[:include_private] == true

        # RFC 9964 doesn't have a representation for the expanded private key
        raise JWT::JWKError, "The private key doesn't have a seed, so it can't be exported as a JWK" unless exported[:priv]

        exported
      end

      def key_digest
        OpenSSL::Digest::SHA256.hexdigest(keypair.public_to_der)
      end

      def []=(key, value)
        raise ArgumentError, 'cannot overwrite cryptographic key attributes' if AKP_KEY_ELEMENTS.include?(key.to_sym)

        super
      end

      private

      def extract_key_params(key)
        case key
        when JWT::JWK::AKP
          # Share the key, since a private key without a seed can't be recreated
          # from the parameters
          key.parameters.dup.tap { @keypair = key.keypair }
        when OpenSSL::PKey::PKey # Accept OpenSSL key as input
          parse_akp_key(key).tap { @keypair = key } # Preserve the object to avoid recreation
        when Hash
          key.transform_keys(&:to_sym)
        else
          raise ArgumentError, 'key must be of type OpenSSL::PKey::PKey or Hash with key parameters'
        end
      end

      # Unlike the other key types, alg is part of an AKP key.  We still let
      # it be given as a parameter, since that's how it's done for the other
      # key types.
      def normalize_alg!(key_params, params)
        key_params[:alg] = key_params.fetch(:alg) { params[:alg] }
        key_params[:alg] = key_params[:alg].to_s if key_params[:alg].is_a?(Symbol)
        params.delete(:alg) if params[:alg].to_s == key_params[:alg]
      end

      def check_jwk_params!(key_params, params)
        normalize_alg!(key_params, params)

        raise ArgumentError, 'cannot overwrite cryptographic key attributes' unless (AKP_KEY_ELEMENTS & params.keys).empty?
        raise JWT::JWKError, "Incorrect 'kty' value: #{key_params[:kty]}, expected #{KTY}" unless key_params[:kty] == KTY

        public_key_size = supported_public_key_size(key_params[:alg])
        raise JWT::JWKError, 'Key format is invalid for AKP' unless key_params[:pub]

        check_key_sizes!(key_params, public_key_size)
      end

      def check_key_sizes!(key_params, public_key_size)
        raise JWT::JWKError, "Invalid public key size for #{key_params[:alg]}" unless decode_param!(key_params, :pub).bytesize == public_key_size
        # RFC 9964 section 4: priv is always the seed, never the expanded key
        raise JWT::JWKError, "Invalid private key size for #{key_params[:alg]}" if key_params.key?(:priv) && decode_param!(key_params, :priv).bytesize != JWA::MlDsa::SEED_SIZE
      end

      # AKP is also used for algorithms we don't support (like SLH-DSA), and
      # OpenSSL might not have ML-DSA.  A JWKS has to be able to skip the key
      # in both cases, like it skips any other unknown key type.  That goes
      # for a key without an alg too, since we can't tell what it's for.
      def supported_public_key_size(alg)
        raise JWT::UnsupportedKeyType, "The AKP key doesn't have an 'alg'" if alg.nil?

        public_key_size = JWA::MlDsa::PARAMETERS.dig(alg, :public_key_size)
        raise JWT::UnsupportedKeyType, "Unsupported AKP algorithm '#{alg}'" unless public_key_size
        raise JWT::UnsupportedKeyType, "#{alg} requires OpenSSL 3.5 or later" unless JWA::MlDsa.supported?

        public_key_size
      end

      def decode_param!(key_params, name)
        value = key_params[name]
        raise JWT::JWKError, "The '#{name}' value of the JWK must be a String" unless value.is_a?(String)

        decode_octets(value)
      rescue JWT::Base64DecodeError
        raise JWT::JWKError, "The '#{name}' value of the JWK is not valid base64url"
      end

      def parse_akp_key(key)
        alg = JWA::MlDsa.key_algorithm(key)
        # Every OpenSSL key without a class of its own ends up here
        raise JWT::JWKError, "Cannot create JWK from a #{key.class} (only ML-DSA keys are supported)" unless alg

        {
          kty: KTY,
          alg: alg,
          pub: encode_octets(JWA::MlDsa.public_key_bytes(key)),
          priv: encode_octets(JWA::MlDsa.seed(key))
        }.compact
      end

      def create_akp_key(alg, pub, priv)
        pub = decode_octets(pub)
        return JWA::MlDsa.create_public_key(alg, pub) unless priv

        JWA::MlDsa.create_private_key(alg, decode_octets(priv)).tap do |key|
          # RFC 9964 section 7.4
          raise JWT::JWKError, "The 'pub' and 'priv' values of the JWK do not match" unless JWA::MlDsa.public_key_bytes(key) == pub
        end
      rescue OpenSSL::PKey::PKeyError => e
        raise JWT::JWKError, "Invalid #{alg} key: #{e.message}"
      end

      def encode_octets(octets)
        return unless octets

        ::JWT::Base64.url_encode(octets)
      end

      def decode_octets(base64_encoded_octets)
        ::JWT::Base64.url_decode(base64_encoded_octets)
      end

      class << self
        def import(jwk_data)
          new(jwk_data)
        end
      end
    end
  end
end
