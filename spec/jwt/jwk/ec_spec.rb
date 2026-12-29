# frozen_string_literal: true

RSpec.describe JWT::JWK::EC do
  let(:ec_key) { test_pkey('ec384-private.pem') }

  describe '.new' do
    subject { described_class.new(keypair) }

    context 'when a keypair with both keys given' do
      let(:keypair) { ec_key }
      it 'creates an instance of the class' do
        expect(subject).to be_a(described_class)
        expect(subject.private?).to eq(true)
      end
    end

    context 'when a keypair with only public key is given' do
      let(:keypair) { test_pkey('ec256-public.pem') }
      it 'creates an instance of the class' do
        expect(subject).to be_a(described_class)
        expect(subject.private?).to eq(false)
      end
    end

    context 'when a number is given' do
      let(:keypair) { 1234 }
      it 'raises an argument error' do
        expect { subject }.to raise_error(ArgumentError, 'key must be of type OpenSSL::PKey::EC or Hash with key parameters')
      end
    end

    context 'when EC with unsupported curve is given' do
      let(:keypair) { OpenSSL::PKey::EC.generate('prime239v2') }
      it 'raises an error' do
        expect { subject }.to raise_error(JWT::JWKError, "Unsupported curve 'prime239v2'")
      end
    end
  end

  describe '#keypair' do
    subject(:jwk) { described_class.new(ec_key) }

    it 'returns the key' do
      expect(jwk.keypair).to eq(ec_key)
    end
  end

  describe '#public_key' do
    context 'when the JWK has a private key' do
      %w[prime256v1 secp256k1 secp384r1 secp521r1].each do |curve|
        context "with curve #{curve}" do
          let(:curve_key) { OpenSSL::PKey::EC.generate(curve) }
          let(:jwk) { described_class.new(curve_key) }

          it 'returns a public-only key matching the curve and point' do
            key = jwk.public_key

            expect(key).to be_a(OpenSSL::PKey::EC)
            expect(key.private_key?).to eq(false)
            expect(key.public_key?).to eq(true)
            expect(key.group.curve_name).to eq(curve)
            expect(key.public_key).to eq(curve_key.public_key)
            expect(key.to_pem).to include('BEGIN PUBLIC KEY')
            expect(key.to_pem).not_to include('PRIVATE KEY')
          end

          it 'verifies tokens signed by the JWK and cannot be used to sign' do
            alg = JWT::JWA::Ecdsa.curve_by_name(curve)[:algorithm]
            token = JWT.encode({ 'data' => 'test' }, jwk.signing_key, alg)

            expect(JWT.decode(token, jwk.public_key, true, algorithm: alg).first).to eq('data' => 'test')
            expect { JWT.encode({ 'data' => 'test' }, jwk.public_key, alg) }.to raise_error(JWT::EncodeError, 'The given key is not a private key')
          end
        end
      end
    end

    context 'when the JWK has only a public key' do
      let(:public_ec_key) { test_pkey('ec256-public.pem') }
      subject(:jwk) { described_class.new(public_ec_key) }

      it 'returns the public key' do
        expect(jwk.public_key).to eq(public_ec_key)
        expect(jwk.public_key.private_key?).to eq(false)
      end
    end
  end

  describe '#verify_key' do
    context 'when the JWK has a private key' do
      subject(:jwk) { described_class.new(ec_key) }

      it 'returns a public-only key without the private part' do
        key = jwk.verify_key

        expect(key).to be_a(OpenSSL::PKey::EC)
        expect(key.private_key?).to eq(false)
        expect(key.public_key?).to eq(true)
        expect(key.public_key).to eq(ec_key.public_key)
        expect(key.to_pem).to include('BEGIN PUBLIC KEY')
        expect(key.to_pem).not_to include('PRIVATE KEY')
      end

      it 'verifies tokens signed by the JWK and cannot be used to sign' do
        token = JWT.encode({ 'data' => 'test' }, jwk.signing_key, 'ES384')

        expect(JWT.decode(token, jwk.verify_key, true, algorithm: 'ES384').first).to eq('data' => 'test')
        expect { JWT.encode({ 'data' => 'test' }, jwk.verify_key, 'ES384') }.to raise_error(JWT::EncodeError, 'The given key is not a private key')
      end
    end

    context 'when the JWK is frozen' do
      it 'returns a public-only key without raising FrozenError' do
        jwk = described_class.new(ec_key).freeze

        expect(jwk.public_key.private_key?).to eq(false)
        expect(jwk.verify_key.private_key?).to eq(false)
      end

      it 'works when decoding with a frozen JWK in a JWKS' do
        jwk = described_class.new(ec_key).freeze
        token = JWT.encode({ 'data' => 'test' }, jwk.signing_key, 'ES384', kid: jwk.kid)
        jwks = JWT::JWK::Set.new(jwk).freeze

        expect(JWT.decode(token, nil, true, algorithms: ['ES384'], jwks: jwks).first).to eq('data' => 'test')
      end
    end

    context 'when the JWK is imported from a private JWK hash' do
      subject(:jwk) { described_class.import(described_class.new(ec_key).export(include_private: true)) }

      it 'returns a public-only key' do
        expect(jwk.private?).to eq(true)
        expect(jwk.verify_key.private_key?).to eq(false)
        expect(jwk.verify_key.public_key).to eq(ec_key.public_key)
      end
    end
  end

  describe '#export' do
    let(:kid) { nil }
    subject { described_class.new(keypair, kid).export }

    context 'when keypair with private key is exported' do
      let(:keypair) { ec_key }
      it 'returns a hash with the both parts of the key' do
        expect(subject).to be_a(Hash)
        expect(subject).to include(:kty, :kid, :x, :y)

        # Exported keys do not currently include private key info,
        # event if the in-memory key had that information.  This is
        # done to match the traditional behavior of RSA JWKs.
        ## expect(subject).to include(:d)
      end
    end

    context 'when keypair with public key is exported' do
      let(:keypair) { test_pkey('ec256-public.pem') }
      it 'returns a hash with the public parts of the key' do
        expect(subject).to be_a(Hash)
        expect(subject).to include(:kty, :kid, :x, :y)

        # Don't include private `d` if not explicitly requested.
        expect(subject).not_to include(:d)
      end

      context 'when a custom "kid" is provided' do
        let(:kid) { 'custom_key_identifier' }
        it 'exports it' do
          expect(subject[:kid]).to eq('custom_key_identifier')
        end
      end
    end

    context 'when private key is requested' do
      subject { described_class.new(keypair).export(include_private: true) }
      let(:keypair) { ec_key }
      it 'returns a hash with the both parts of the key' do
        expect(subject).to be_a(Hash)
        expect(subject).to include(:kty, :kid, :x, :y)

        # `d` is the private part.
        expect(subject).to include(:d)
      end
    end

    # RFC 7518 section 6.2.2.1: d is as long as the curve order, so a private key
    # that starts with zero bytes keeps them
    { 'P-256' => 32, 'P-256K' => 32, 'P-384' => 48, 'P-521' => 66 }.each do |crv, size|
      context "when a #{crv} private key with leading zero bytes is exported" do
        # The private key 1 has the generator as its public key
        let(:keypair) do
          generator = OpenSSL::PKey::EC::Group.new(described_class.to_openssl_curve(crv)).generator
          x, y = generator.to_bn.to_s(2).unpack("xa#{size}a#{size}").map { |coordinate| JWT::Base64.url_encode(coordinate) }
          described_class.new({ kty: 'EC', crv: crv, x: x, y: y, d: JWT::Base64.url_encode("\x01") }).keypair
        end

        it 'pads d to the length of the curve order' do
          d = JWT::Base64.url_decode(described_class.new(keypair).export(include_private: true)[:d])

          expect(d).to eq("#{"\x00" * (size - 1)}\x01")
        end
      end
    end

    # RFC 7518 sections 6.2.1.2 and 6.2.1.3: x and y are always the full
    # uncompressed coordinates regardless of the key's point conversion form
    context 'when a key uses compressed point conversion form' do
      { 'P-256' => 32, 'P-256K' => 32, 'P-384' => 48, 'P-521' => 66 }.each do |crv, size|
        context "with curve #{crv}" do
          let(:openssl_curve) { described_class.to_openssl_curve(crv) }
          let(:compressed_key) do
            group = OpenSSL::PKey::EC::Group.new(openssl_curve)
            group.point_conversion_form = :compressed
            OpenSSL::PKey::EC.generate(group)
          end
          let(:uncompressed_public_key) do
            group = OpenSSL::PKey::EC::Group.new(openssl_curve)
            point = OpenSSL::PKey::EC::Point.new(group, compressed_key.public_key.to_bn).to_bn.to_s(2)
            der = OpenSSL::ASN1::Sequence([
                                            OpenSSL::ASN1::Sequence([OpenSSL::ASN1::ObjectId('id-ecPublicKey'), OpenSSL::ASN1::ObjectId(openssl_curve)]),
                                            OpenSSL::ASN1::BitString(point)
                                          ]).to_der
            OpenSSL::PKey::EC.new(der)
          end

          it 'exports the full uncompressed x and y coordinates and matching kid' do
            jwk = described_class.new(compressed_key)
            uncompressed_jwk = described_class.new(uncompressed_public_key)

            expect(jwk.export).to eq(uncompressed_jwk.export)
            expect(JWT::Base64.url_decode(jwk[:x]).bytesize).to eq(size)
            expect(JWT::Base64.url_decode(jwk[:y]).bytesize).to eq(size)
            expect(jwk).to eq(uncompressed_jwk)
            expect(compressed_key.group.point_conversion_form).to eq(:compressed)
          end

          it 'produces the same RFC 7638 thumbprint as the uncompressed key' do
            compressed_kid = described_class.new(compressed_key, nil, kid_generator: JWT::JWK::Thumbprint).kid
            uncompressed_kid = described_class.new(uncompressed_public_key, nil, kid_generator: JWT::JWK::Thumbprint).kid

            expect(compressed_kid).to eq(uncompressed_kid)
          end

          it 'round-trips through export and import and verifies signatures' do
            jwk = described_class.new(compressed_key)
            reimported_public = described_class.import(jwk.export)
            reimported_private = described_class.import(jwk.export(include_private: true))
            alg = JWT::JWA::Ecdsa.curve_by_name(openssl_curve)[:algorithm]
            token = JWT.encode({ 'data' => 'test' }, compressed_key, alg)

            expect(reimported_private.private?).to eq(true)
            expect(JWT.decode(token, reimported_public.verify_key, true, algorithm: alg).first).to eq('data' => 'test')
          end

          it 'exports a compressed DER public key identically to the uncompressed key' do
            compressed_point = compressed_key.public_key.to_bn.to_s(2)
            der = OpenSSL::ASN1::Sequence([
                                            OpenSSL::ASN1::Sequence([OpenSSL::ASN1::ObjectId('id-ecPublicKey'), OpenSSL::ASN1::ObjectId(openssl_curve)]),
                                            OpenSSL::ASN1::BitString(compressed_point)
                                          ]).to_der
            compressed_public_key = OpenSSL::PKey::EC.new(der)

            expect(described_class.new(compressed_public_key).export).to eq(described_class.new(uncompressed_public_key).export)
          end
        end
      end
    end

    context 'when a key uses hybrid point conversion form' do
      let(:hybrid_key) do
        group = OpenSSL::PKey::EC::Group.new('prime256v1')
        group.point_conversion_form = :hybrid
        OpenSSL::PKey::EC.generate(group)
      end

      it 'exports valid uncompressed coordinates that round-trip through import' do
        jwk = described_class.new(hybrid_key)
        reimported = described_class.import(jwk.export)
        token = JWT.encode({ 'data' => 'test' }, hybrid_key, 'ES256')

        expect(JWT.decode(token, reimported.verify_key, true, algorithm: 'ES256').first).to eq('data' => 'test')
        expect(hybrid_key.group.point_conversion_form).to eq(:hybrid)
      end
    end

    context 'when a common parameter is given' do
      let(:parameters) { { use: 'sig' } }
      let(:keypair) { ec_key }
      subject { described_class.new(keypair, parameters).export }
      it 'returns a hash including the common parameter' do
        expect(subject).to include(:use)
      end
    end
  end

  describe '#verify' do
    let(:data) { 'data_to_sign' }
    let(:signature) { jwk.sign(data: data) }

    context 'when jwk is missing the alg parameter' do
      let(:jwk) { described_class.new(ec_key) }

      context 'when the signature is valid' do
        it 'returns true' do
          expect(jwk.verify(data: data, signature: signature)).to be(true)
        end
      end
    end

    context 'when jwk has alg parameter' do
      let(:jwk) { described_class.new(ec_key, alg: 'ES384') }

      context 'when the signature is valid' do
        it 'returns true' do
          expect(jwk.verify(data: data, signature: signature)).to be(true)
        end
      end

      context 'when the signature is invalid' do
        it 'returns false' do
          expect(jwk.verify(data: data, signature: 'invalid')).to be(false)
        end
      end
    end

    context 'when the jwk has an invalid alg header' do
      let(:rsa) { described_class.new(ec_key, alg: 'INVALID') }
      it 'raises JWT::VerificationKeyError' do
        expect { rsa.verify(data: data, signature: 'signature') }.to raise_error(JWT::VerificationKeyError, 'Algorithm not supported')
      end
    end

    context 'when the jwk has none as the alg parameter' do
      let(:rsa) { described_class.new(ec_key, alg: 'none') }
      it 'raises JWT::JWKError' do
        expect { rsa.verify(data: data, signature: 'signature') }.to raise_error(JWT::JWKError, 'none algorithm usage not supported via JWK')
      end
    end

    context 'when the jwk has HS256 as the alg parameter' do
      let(:rsa) { described_class.new(ec_key, alg: 'HS256') }
      it 'raises JWT::VerificationKeyError' do
        expect { rsa.verify(data: data, signature: 'signature') }.to raise_error(JWT::VerificationKeyError, 'HMAC key expected to be a String')
      end
    end
  end

  describe '.to_openssl_curve' do
    context 'when a valid curve name is given' do
      it 'returns the corresponding OpenSSL curve name' do
        expect(JWT::JWK::EC.to_openssl_curve('P-256')).to eq('prime256v1')
        expect(JWT::JWK::EC.to_openssl_curve('P-384')).to eq('secp384r1')
        expect(JWT::JWK::EC.to_openssl_curve('P-521')).to eq('secp521r1')
        expect(JWT::JWK::EC.to_openssl_curve('P-256K')).to eq('secp256k1')
        expect(JWT::JWK::EC.to_openssl_curve('secp256k1')).to eq('secp256k1')
      end
    end
    context 'when an invalid curve name is given' do
      it 'raises an error' do
        expect { JWT::JWK::EC.to_openssl_curve('invalid-curve') }.to raise_error(JWT::JWKError, 'Invalid curve provided')
      end
    end
  end

  describe '.import' do
    subject { described_class.import(params) }
    let(:include_private) { false }
    let(:exported_key) { described_class.new(keypair).export(include_private: include_private) }

    %w[P-256 P-384 P-521 P-256K].each do |crv|
      context "when crv=#{crv}" do
        let(:openssl_curve) { JWT::JWK::EC.to_openssl_curve(crv) }
        let(:ec_key) { OpenSSL::PKey::EC.generate(openssl_curve) }

        context 'when keypair is private' do
          let(:include_private) { true }
          let(:keypair) { ec_key }
          let(:params) { exported_key }

          it 'returns a private key' do
            expect(subject.private?).to eq(true)
            expect(subject).to be_a(described_class)

            # Regular export returns only the non-private parts.
            public_only = exported_key.reject { |k, _v| k == :d }
            expect(subject.export).to eq(public_only)

            # Private export returns the original input.
            expect(subject.export(include_private: true)).to eq(exported_key)
          end

          context 'with a custom "kid" value' do
            let(:exported_key) do
              super().merge(kid: 'custom_key_identifier')
            end
            it 'imports that "kid" value' do
              expect(subject.kid).to eq('custom_key_identifier')
            end
          end
        end

        context 'when keypair is public' do
          context 'returns a public key' do
            let(:keypair) { test_pkey('ec256-public.pem') }
            let(:params) { exported_key }

            it 'returns a hash with the public parts of the key' do
              expect(subject).to be_a(described_class)
              expect(subject.private?).to eq(false)
              expect(subject.export).to eq(exported_key)
            end
          end
        end
      end

      context 'with missing 0-byte at the start of EC coordinates' do
        let(:example_keysets) do
          [
            '{"kty":"EC","crv":"P-256","x":"0Nv5IKAlkvXuAKmOmFgmrwXKR7qGePOzu_7RXg5msw","y":"FqnPSNutcjfvXNlufwb7nLJuUEnBkbMdZ3P79nY9c3k"}',
            '{"kty":"EC","crv":"P-256","x":"xGjPg-7meZamM_yfkGeBUB2eJ5c82Y8vQdXwi5cVGw","y":"9FwKAuJacVyEy71yoVn1u1ETsQoiwF7QfkfXURGxg14"}',
            '{"kty":"EC","crv":"P-256","x":"yTvy0bwt5s29mIg1DMq-IjZH4pDgZIN9keEEaSuWZhk","y":"a0nrmd8qz8jpZDgpY82Rgv3vZ5xiJuiAoMIuRlGnaw"}',
            '{"kty":"EC","crv":"P-256","x":"yJen7AW4lLUTMH4luDj0wlMNSGCuOBB5R-ZoxlAU_g","y":"aMbA-M6ORHePSatiPVz_Pzu7z2XRnKMzK-HIscpfud8"}',
            '{"kty":"EC","crv":"P-256","x":"p_D00Z1ydC7mBIpSKPUUrzVzY9Fr5NMhhGfnf4P9guw","y":"lCqM3B_s04uhm7_91oycBvoWzuQWJCbMoZc46uqHXA"}',
            '{"kty":"EC","crv":"P-256","x":"hKS-vxV1bvfZ2xOuHv6Qt3lmHIiArTnhWac31kXw3w","y":"f_UWjrTpmq_oTdfss7YJ-9dEiYw_JC90kwAE-y0Yu-w"}',
            '{"kty":"EC","crv":"P-256","x":"3W22hN16OJN1XPpUQuCxtwoBRlf-wGyBNIihQiTmSdI","y":"eUaveaPQ4CpyfY7sfCqEF1DCOoxHdMpPHW15BmUF0w"}',
            '{"kty":"EC","crv":"P-256","x":"oq_00cGL3SxUZTA-JvcXALhfQya7elFuC7jcJScN7Bs","y":"1nNPIinv_gQiwStfx7vqs7Vt_MSyzoQDy9sCnZlFfg"}',
            '{"crv":"P-521","kty":"EC","x":"AMNQr/q+YGv4GfkEjrXH2N0+hnGes4cCqahJlV39m3aJpqSK+uiAvkRE5SDm2bZBc3YHGzhDzfMTUpnvXwjugUQP","y":"fIwouWsnp44Fjh2gBmO8ZafnpXZwLOCoaT5itu/Q4Z6j3duRfqmDsqyxZueDA3Gaac2LkbWGplT7mg4j7vCuGsw="}'
          ]
        end

        it 'prepends a 0-byte to either X or Y coordinate so that the keys decode correctly' do
          example_keysets.each do |keyset_json|
            jwk = described_class.import(JSON.parse(keyset_json))
            expect(jwk).to be_kind_of(JWT::JWK::EC)
          end
        end
      end
    end

    context 'when a secp256k1 OpenSSL key is exported' do
      let(:ec_key) { OpenSSL::PKey::EC.generate('secp256k1') }
      let(:keypair) { ec_key }
      let(:params) { exported_key }

      it 'uses the curve name registered by RFC 8812' do
        expect(subject.export[:crv]).to eq('secp256k1')
      end
    end

    context 'when crv is the earlier name P-256K' do
      let(:ec_key) { OpenSSL::PKey::EC.generate('secp256k1') }
      let(:keypair) { ec_key }
      let(:include_private) { true }
      let(:params) { exported_key.merge(crv: 'P-256K') }

      it 'imports the key and keeps the given curve name' do
        expect(subject.verify_key.group.curve_name).to eq('secp256k1')
        expect(subject.export(include_private: true)).to eq(params)
      end
    end

    context 'when crv is the RFC 8812 name secp256k1' do
      let(:ec_key) { OpenSSL::PKey::EC.generate('secp256k1') }
      let(:keypair) { ec_key }
      let(:include_private) { true }
      let(:params) { exported_key.merge(crv: 'secp256k1') }

      it 'imports the key and keeps the given curve name' do
        expect(subject.private?).to eq(true)
        expect(subject.verify_key.group.curve_name).to eq('secp256k1')
        expect(subject.export(include_private: true)).to eq(params)
      end

      it 'verifies an ES256K token' do
        token = JWT.encode({ 'sub' => '1' }, ec_key, 'ES256K', kid: subject.kid)
        jwks = { keys: [params.reject { |k, _v| k == :d }] }

        payload, = JWT.decode(token, nil, true, algorithms: ['ES256K'], jwks: jwks)
        expect(payload).to eq('sub' => '1')
      end
    end

    context 'when the coordinates are not a point on the given curve' do
      let(:ec_key) { OpenSSL::PKey::EC.generate('prime256v1') }
      let(:keypair) { ec_key }
      let(:public_params) { exported_key }

      {
        'the curve does not match the coordinates' => ->(params) { params.merge(crv: 'P-384') },
        'the point is not on the curve' => ->(params) { params.merge(y: params[:x]) }
      }.each do |description, invalidate|
        context "when #{description}" do
          let(:params) { invalidate.call(public_params) }

          it 'raises a JWT::JWKError when the key is used' do
            jwk = subject
            %i[verify_key private? export].each do |method_name|
              expect { jwk.public_send(method_name) }.to raise_error(JWT::JWKError, /Invalid EC point for curve/) do |error|
                expect(error.cause).to be_a(OpenSSL::PKey::EC::Point::Error)
              end
            end
          end

          it 'raises a JWT::JWKError when decoding with a JWKS' do
            token = JWT.encode({ 'sub' => '1' }, ec_key, 'ES256', kid: 'ec-key')
            jwks = { keys: [params.merge(kid: 'ec-key')] }

            expect do
              JWT.decode(token, nil, true, algorithms: ['ES256'], jwks: jwks)
            end.to raise_error(JWT::JWKError, /Invalid EC point for curve/)
          end
        end
      end
    end

    context 'when a key parameter is not a string' do
      let(:ec_key) { OpenSSL::PKey::EC.generate('prime256v1') }
      let(:keypair) { ec_key }
      let(:include_private) { true }

      %i[x y d].each do |member|
        [7, 1.5, true, ['x'], { 'a' => 1 }].each do |value|
          context "when #{member} is #{value.inspect}" do
            let(:params) { exported_key.merge(member => value) }

            it 'raises a JWT::JWKError when the key is used' do
              jwk = subject
              %i[verify_key private? export].each do |method_name|
                expect { jwk.public_send(method_name) }.to raise_error(JWT::JWKError, 'EC JWK key parameters must be base64url-encoded strings')
              end
            end
          end
        end
      end

      it 'raises a JWT::JWKError when decoding with a JWKS' do
        token = JWT.encode({ 'sub' => '1' }, ec_key, 'ES256', kid: 'ec-key')
        jwks = { keys: [exported_key.merge(x: 7, kid: 'ec-key')] }

        expect do
          JWT.decode(token, nil, true, algorithms: ['ES256'], jwks: jwks)
        end.to raise_error(JWT::JWKError, 'EC JWK key parameters must be base64url-encoded strings')
      end
    end

    context 'when the private key does not belong to the public point' do
      %w[P-256 P-384 P-521 P-256K].each do |crv|
        context "when crv=#{crv}" do
          let(:openssl_curve) { JWT::JWK::EC.to_openssl_curve(crv) }
          let(:ec_key) { OpenSSL::PKey::EC.generate(openssl_curve) }
          let(:keypair) { ec_key }
          let(:include_private) { true }
          let(:size) { JWT::Base64.url_decode(exported_key[:x]).bytesize }

          {
            'the value belongs to another key' => ->(_order) { OpenSSL::PKey::EC.generate(openssl_curve).private_key },
            'the value is zero' => ->(_order) { OpenSSL::BN.new(0) },
            'the value is the group order' => ->(order) { order },
            'the value is longer than the group order' => ->(order) { order << 8 },
            'the value is the private key plus the group order' => ->(order) { ec_key.private_key + order }
          }.each do |description, private_value|
            context "when #{description}" do
              let(:params) do
                d = instance_exec(ec_key.group.order, &private_value)
                exported_key.merge(crv: crv, d: JWT::Base64.url_encode(d.to_s(2).rjust(size, "\0")))
              end

              it 'raises a JWT::JWKError when the key is used' do
                jwk = subject
                %i[signing_key verify_key private? export].each do |method_name|
                  expect { jwk.public_send(method_name) }.to raise_error(JWT::JWKError, "Invalid EC private key for curve #{crv}")
                end
              end
            end
          end
        end
      end
    end
  end
end
