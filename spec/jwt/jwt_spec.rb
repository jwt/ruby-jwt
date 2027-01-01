# frozen_string_literal: true

RSpec.describe JWT do
  let(:payload) { { 'user_id' => 'some@user.tld' } }
  let(:secret) { 'My$ecretK3y' }
  let(:rsa_private) { test_pkey('rsa-2048-private.pem') }
  let(:rsa_public) { test_pkey('rsa-2048-public.pem') }

  context 'alg: NONE' do
    let(:alg) { 'none' }
    let(:encoded_token) { 'eyJhbGciOiJub25lIn0.eyJ1c2VyX2lkIjoic29tZUB1c2VyLnRsZCJ9.' }

    it 'should generate a valid token' do
      token = JWT.encode(payload, nil, alg)

      expect(token).to eq(encoded_token)
    end

    context 'decoding without verification' do
      it 'should decode a valid token' do
        jwt_payload, header = JWT.decode(encoded_token, nil, false)

        expect(header['alg']).to eq(alg)
        expect(jwt_payload).to eq(payload)
      end
    end

    context 'decoding with verification' do
      context 'without specifying the none algorithm' do
        it 'should fail to decode the token' do
          expect do
            JWT.decode(encoded_token, nil, true)
          end.to raise_error(JWT::IncorrectAlgorithm)
        end
      end

      context 'specifying the none algorithm' do
        context 'when the claims are valid' do
          it 'should decode the token' do
            jwt_payload, header = JWT.decode(encoded_token, nil, true, { algorithms: 'none' })

            expect(header['alg']).to eq('none')
            expect(jwt_payload).to eq(payload)
          end

          it 'decodes a two-segment none token' do
            two_segment_token = encoded_token.delete_suffix('.')
            jwt_payload, header = JWT.decode(two_segment_token, nil, true, { algorithms: 'none' })

            expect(header['alg']).to eq('none')
            expect(jwt_payload).to eq(payload)
          end

          it 'rejects a none token with a non-empty signature' do
            tampered_token = "#{encoded_token}#{JWT::Base64.url_encode('forged')}"

            expect do
              JWT.decode(tampered_token, nil, true, { algorithms: 'none' })
            end.to raise_error(JWT::VerificationError, 'Signature verification failed')
          end

          it 'rejects a none token with a non-empty signature even when a key is given' do
            tampered_token = "#{encoded_token}#{JWT::Base64.url_encode('forged')}"

            expect do
              JWT.decode(tampered_token, 'key', true, { algorithms: 'none' })
            end.to raise_error(JWT::VerificationError, 'Signature verification failed')
          end

          it 'rejects a none token with an invalid base64 signature' do
            tampered_token = "#{encoded_token}==="

            expect do
              JWT.decode(tampered_token, nil, true, { algorithms: 'none' })
            end.to raise_error(JWT::Base64DecodeError, 'Invalid base64 encoding')
          end

          it 'decodes a none token with a JWK, array, or false key' do
            jwk = JWT::JWK.new(rsa_public, alg: 'RS256')

            [jwk, [jwk], [], false].each do |key|
              jwt_payload, header = JWT.decode(encoded_token, key, true, { algorithms: 'none' })
              expect(header['alg']).to eq('none')
              expect(jwt_payload).to eq(payload)
            end
          end

          it 'rejects an uppercase NONE token with no key' do
            header_segment = JWT::Base64.url_encode('{"alg":"NONE"}')
            payload_segment = encoded_token.split('.')[1]

            expect do
              JWT.decode("#{header_segment}.#{payload_segment}.", nil, true, { algorithms: 'none' })
            end.to raise_error(JWT::SignatureError, 'No verification key available')

            expect do
              JWT.decode("#{header_segment}.#{payload_segment}", nil, true, { algorithms: 'none' })
            end.to raise_error(JWT::MalformedTokenError, 'Not enough or too many segments')
          end

          it 'decodes an uppercase NONE token with a key and deprecation warning and rejects one with a non-empty signature' do
            JWT.configuration.deprecation_warnings = :warn
            header_segment = JWT::Base64.url_encode('{"alg":"NONE"}')
            payload_segment = encoded_token.split('.')[1]
            uppercase_token = "#{header_segment}.#{payload_segment}."

            expect do
              jwt_payload, header = JWT.decode(uppercase_token, 'key', true, { algorithms: 'none' })
              expect(header['alg']).to eq('NONE')
              expect(jwt_payload).to eq(payload)
            end.to output(/\[DEPRECATION WARNING\] The alg header NONE only matches none when the case is ignored/).to_stderr

            tampered_uppercase = "#{uppercase_token}#{JWT::Base64.url_encode('forged')}"
            expect do
              JWT.decode(tampered_uppercase, 'key', true, { algorithms: 'none' })
            end.to raise_error(JWT::VerificationError, 'Signature verification failed')
          end
        end

        context 'when the claims are invalid' do
          let(:encoded_token) { JWT.encode({ exp: 0 }, nil, 'none') }
          it 'should fail to decode the token' do
            expect do
              JWT.decode(encoded_token, nil, true)
            end.to raise_error(JWT::IncorrectAlgorithm)
          end
        end
      end
    end
  end

  {
    'HS256' => 'eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyX2lkIjoic29tZUB1c2VyLnRsZCJ9.kWOVtIOpWcG7JnyJG0qOkTDbOy636XrrQhMm_8JrRQ8',
    'HS384' => 'eyJhbGciOiJIUzM4NCJ9.eyJ1c2VyX2lkIjoic29tZUB1c2VyLnRsZCJ9.VuV4j4A1HKhWxCNzEcwc9qVF3frrEu-BRLzvYPkbWO0LENRGy5dOiBQ34remM3XH',
    'HS512' => 'eyJhbGciOiJIUzUxMiJ9.eyJ1c2VyX2lkIjoic29tZUB1c2VyLnRsZCJ9.8zNtCBTJIZTHpZ-BkhR-6sZY1K85Nm5YCKqV3AxRdsBJDt_RR-REH2db4T3Y0uQwNknhrCnZGvhNHrvhDwV1kA'
  }.each do |alg, encoded_token|
    context "alg: #{alg}" do
      it 'should generate a valid token' do
        token = JWT.encode(payload, secret, alg)

        expect(token).to eq(encoded_token)
      end

      it 'should decode a valid token' do
        jwt_payload, header = JWT.decode(encoded_token, secret, true, algorithm: alg)

        expect(header['alg']).to eq(alg)
        expect(jwt_payload).to eq(payload)
      end

      it 'wrong secret should raise JWT::VerificationError' do
        expect do
          JWT.decode(encoded_token, 'wrong_secret', true, algorithm: alg)
        end.to raise_error(JWT::VerificationError)
      end

      it 'wrong secret and verify = false should not raise an error' do
        expect do
          JWT.decode(encoded_token, 'wrong_secret', false)
        end.not_to raise_error
      end
    end
  end

  {
    'RS256' => 'eyJhbGciOiJSUzI1NiJ9.eyJ1c2VyX2lkIjoic29tZUB1c2VyLnRsZCJ9.eSXvWP4GViiwUALj_-qTxU68I1oM0XjgDsCZBBUri2Ghh9d75QkVDoZ_v872GaqunN5A5xcnBK0-cOq-CR6OwibgJWfOt69GNzw5RrOfQ2mz3QI3NYEq080nF69h8BeqkiaXhI24Q51joEgfa9aj5Y-oitLAmtDPYTm7vTcdGufd6AwD3_3jajKBwkh0LPSeMtbe_5EyS94nFoEF9OQuhJYjUmp7agsBVa8FFEjVw5jEgVqkvERSj5hSY4nEiCAomdVxIKBfykyi0d12cgjhI7mBFwWkPku8XIPGZ7N8vpiSLdM68BnUqIK5qR7NAhtvT7iyLFgOqhZNUQ6Ret5VpQ',
    'RS384' => 'eyJhbGciOiJSUzM4NCJ9.eyJ1c2VyX2lkIjoic29tZUB1c2VyLnRsZCJ9.Sfgk56moPghtsjaP4so6tOy3I553mgwX-5gByMC6dX8lpeWgsxSeAd_K8IyO7u4lwYOL0DSftnqO1HEOuN1AKyBbDvaTXz3u2xNA2x4NYLdW4AZA6ritbYcKLO5BHTXw5ueMbtA1jjGXP0zI_aK2iJTMBmB8SCF88RYBUH01Tyf4PlLj98pGL-v3prZd6kZkIeRJ3326h04hslcB5HQKmgeBk24QNLIoIC-CD329HPjJ7TtGx01lj-ehTBnwVbBGzYFAyoalV5KgvL_MDOfWPr1OYHnR5s_Fm6_3Vg4u6lBljvHOrmv4Nfx7d8HLgbo8CwH4qn1wm6VQCtuDd-uhRg',
    'RS512' => 'eyJhbGciOiJSUzUxMiJ9.eyJ1c2VyX2lkIjoic29tZUB1c2VyLnRsZCJ9.LIIAUEuCkGNdpYguOO5LoW4rZ7ED2POJrB0pmEAAchyTdIK4HKh1jcLxc6KyGwZv40njCgub3y72q6vcQTn7oD0zWFCVQRIDW1911Ii2hRNHuigiPUnrnZh1OQ6z65VZRU6GKs8omoBGU9vrClBU0ODqYE16KxYmE_0n4Xw2h3D_L1LF0IAOtDWKBRDa3QHwZRM9sHsHNsBuD5ye9KzDYN1YALXj64LBfA-DoCKfpVAm9NkRPOyzjR2X2C3TomOSJgqWIVHJucudKDDAZyEbO4RA5pI-UFYy1370p9bRajvtDyoBuLDCzoSkMyQ4L2DnLhx5CbWcnD7Cd3GUmnjjTA'
  }.each do |alg, encoded_token|
    context "alg: #{alg}" do
      it 'should generate a valid token' do
        token = JWT.encode(payload, rsa_private, alg)

        expect(token).to eq(encoded_token)
      end

      it 'should decode a valid token' do
        jwt_payload, header = JWT.decode(encoded_token, rsa_public, true, algorithm: alg)

        expect(header['alg']).to eq(alg)
        expect(jwt_payload).to eq(payload)
      end

      it 'should decode a valid token using algorithm hash string key' do
        jwt_payload, header = JWT.decode(encoded_token, rsa_public, true, 'algorithm' => alg)

        expect(header['alg']).to eq(alg)
        expect(jwt_payload).to eq(payload)
      end

      it 'wrong key should raise JWT::VerificationError' do
        key = test_pkey('rsa-2048-wrong-public.pem')

        expect do
          JWT.decode(encoded_token, key, true, algorithm: alg)
        end.to raise_error(JWT::VerificationError)
      end

      it 'wrong key and verify = false should not raise an error' do
        key = test_pkey('rsa-2048-wrong-public.pem')

        expect do
          JWT.decode(encoded_token, key, false)
        end.not_to raise_error
      end
    end
  end

  %w[ES256 ES384 ES512 ES256K].each do |alg|
    context "alg: #{alg}" do
      let(:private_key) { test_pkey("ec#{alg[2..-1].downcase}-private.pem") }
      let(:public_key) { test_pkey("ec#{alg[2..-1].downcase}-public.pem") }
      let(:encoded_token) { JWT.encode(payload, private_key, alg) }
      let(:wrong_key) { OpenSSL::PKey::EC.generate(private_key.group.curve_name) }

      it 'should generate a valid token' do
        header, body, signature = encoded_token.split('.')

        expect(header).to eql(Base64.urlsafe_encode64({ alg: alg }.to_json, padding: false))
        expect(body).to eql(Base64.urlsafe_encode64(payload.to_json, padding: false))
        expect(signature).not_to be_empty
      end

      it 'should decode a valid token' do
        jwt_payload, header = JWT.decode(encoded_token, public_key, true, algorithm: alg)

        expect(header['alg']).to eq(alg)
        expect(jwt_payload).to eq(payload)
      end

      it 'wrong key should raise JWT::VerificationError' do
        expect do
          JWT.decode(encoded_token, wrong_key, true, algorithm: alg)
        end.to raise_error(JWT::VerificationError)
      end

      it 'wrong key and verify = false should not raise an error' do
        expect do
          JWT.decode(encoded_token, wrong_key, false)
        end.not_to raise_error
      end
    end
  end

  %w[PS256 PS384 PS512].each do |alg|
    context "alg: #{alg}" do
      before(:each) do
        skip 'OpenSSL gem missing RSA-PSS support' unless OpenSSL::PKey::RSA.method_defined?(:sign_pss)
      end

      let(:encoded_token) { JWT.encode(payload, rsa_private, alg) }
      let(:wrong_key) { test_pkey('rsa-2048-wrong-public.pem') }

      it 'should generate a valid token' do
        token = encoded_token

        header, body, signature = token.split('.')

        expect(header).to eql(Base64.urlsafe_encode64({ alg: alg }.to_json, padding: false))
        expect(body).to   eql(Base64.urlsafe_encode64(payload.to_json, padding: false))

        # Validate signature is made of up header and body of JWT
        translated_alg  = alg.gsub('PS', 'sha')
        valid_signature = rsa_public.verify_pss(
          translated_alg,
          JWT::Base64.url_decode(signature),
          [header, body].join('.'),
          salt_length: :auto,
          mgf1_hash: translated_alg
        )
        expect(valid_signature).to be(true)
      end

      it 'should decode a valid token' do
        jwt_payload, header = JWT.decode(encoded_token, rsa_public, true, algorithm: alg)

        expect(header['alg']).to eq(alg)
        expect(jwt_payload).to eq(payload)
      end

      it 'wrong key should raise JWT::VerificationError' do
        expect do
          JWT.decode(encoded_token, wrong_key, true, algorithm: alg)
        end.to raise_error(JWT::VerificationError)
      end

      it 'wrong key and verify = false should not raise an error' do
        expect do
          JWT.decode(encoded_token, wrong_key, false)
        end.not_to raise_error
      end
    end
  end

  context 'Invalid' do
    it 'invalid algorithm should raise EncodeError' do
      expect do
        JWT.encode(payload, 'secret', 'HS255')
      end.to raise_error(JWT::EncodeError)
    end

    it 'raises "No verification key available" error' do
      token = JWT.encode({}, 'foo')
      expect { JWT.decode(token, nil, true) }.to raise_error(JWT::SignatureError, 'No verification key available')
    end

    it 'ECDSA curve_name mismatch should raise JWT::EncodeError when encoding' do
      key = OpenSSL::PKey::EC.generate('secp256k1')

      expect do
        JWT.encode(payload, key, 'ES256')
      end.to raise_error(JWT::EncodeError, 'payload algorithm is ES256 but ES256K signing key was provided')
    end

    it 'ECDSA curve_name mismatch should raise JWT::IncorrectAlgorithm when decoding' do
      key = OpenSSL::PKey::EC.generate('secp256k1')
      token = JWT.encode(payload, test_pkey('ec256-private.pem'), 'ES256')

      expect do
        JWT.decode(token, key, true, algorithm: 'ES256')
      end.to raise_error(JWT::IncorrectAlgorithm, 'payload algorithm is ES256 but ES256K verification key was provided')
    end
  end

  context 'Verify' do
    context 'when key given as an array with multiple possible keys' do
      let(:payload) { { 'data' => 'data' } }
      let(:token)   { JWT.encode(payload, secret, 'HS256') }
      let(:secret)  { 'hmac_secret' }

      it 'should be able to verify signature when block returns multiple keys' do
        decoded_token = JWT.decode(token, nil, true, { algorithm: 'HS256' }) do
          ['not_the_secret', secret]
        end
        expect(decoded_token.first).to eq(payload)
      end

      it 'should be able to verify signature when multiple keys given as a parameter' do
        decoded_token = JWT.decode(token, ['not_the_secret', secret], true, { algorithm: 'HS256' })
        expect(decoded_token.first).to eq(payload)
      end

      it 'should fail if only invalid keys are given' do
        expect do
          JWT.decode(token, %w[not_the_secret not_the_secret_2], true, { algorithm: 'HS256' })
        end.to raise_error(JWT::VerificationError, 'Signature verification failed')
      end

      it 'should be able to verify signature when a key of another type comes first' do
        decoded_token = JWT.decode(token, [test_pkey('ec256-private.pem'), secret], true, { algorithm: 'HS256' })
        expect(decoded_token.first).to eq(payload)
      end

      it 'should be able to verify signature when the block returns a key of another type first' do
        decoded_token = JWT.decode(token, nil, true, { algorithm: 'HS256' }) do
          [test_pkey('ec256-private.pem'), secret]
        end
        expect(decoded_token.first).to eq(payload)
      end

      it 'should report the key of another type if no key matches' do
        expect do
          JWT.decode(token, [test_pkey('ec256-private.pem'), 'not_the_secret'], true, { algorithm: 'HS256' })
        end.to raise_error(JWT::VerificationKeyError, 'HMAC key expected to be a String')
      end

      it 'should be able to verify signature when an EC key on another curve comes first' do
        es384_token = JWT.encode(payload, test_pkey('ec384-private.pem'), 'ES384')
        keys = [test_pkey('ec256-public.pem'), test_pkey('ec384-public.pem')]

        expect(JWT.decode(es384_token, keys, true, { algorithm: 'ES384' }).first).to eq(payload)
        expect(JWT.decode(es384_token, keys, true, { algorithms: %w[ES256 ES384] }).first).to eq(payload)
      end
    end

    context 'when a JWK is given as the key' do
      let(:payload) { { 'data' => 'data' } }
      let(:jwk) { JWT::JWK.new(test_pkey('rsa-2048-private.pem'), alg: 'RS256') }
      let(:token) { JWT.encode(payload, jwk.signing_key, 'RS256') }

      it 'verifies the signature with the JWK' do
        expect(JWT.decode(token, jwk, true, { algorithm: 'RS256' })).to eq([payload, { 'alg' => 'RS256' }])
      end

      it 'verifies the signature with the JWK when several algorithms are allowed' do
        expect(JWT.decode(token, jwk, true, { algorithms: %w[RS256 RS512] }).first).to eq(payload)
      end

      it 'verifies the signature with a JWK returned by the key finder' do
        expect(JWT.decode(token, nil, true, { algorithm: 'RS256' }) { jwk }.first).to eq(payload)
      end

      it 'verifies the signature with an EC JWK without an alg' do
        ec_jwk = JWT::JWK.new(test_pkey('ec256-private.pem'))
        es256_token = JWT.encode(payload, ec_jwk.signing_key, 'ES256')

        expect(JWT.decode(es256_token, ec_jwk, true, { algorithm: 'ES256' }).first).to eq(payload)
      end

      it 'names the algorithms when the JWK is for another algorithm' do
        rs512_jwk = JWT::JWK.new(test_pkey('rsa-2048-private.pem'), alg: 'RS512')

        expect do
          JWT.decode(token, rs512_jwk, true, { algorithm: 'RS256' })
        end.to raise_error(JWT::VerificationKeyError, 'Provided JWKs do not support one of the specified algorithms: RS256')
      end

      it 'rejects a token whose alg header is not the algorithm of the JWK' do
        rs512_jwk = JWT::JWK.new(test_pkey('rsa-2048-private.pem'), alg: 'RS512')
        forged_token = JWT::Token.new(payload: payload, header: { 'alg' => 'RS256' })
                                 .tap { |t| t.sign!(algorithm: 'RS512', key: rs512_jwk.signing_key) }
                                 .jwt

        expect do
          JWT.decode(forged_token, rs512_jwk, true, { algorithms: %w[RS256 RS512] })
        end.to raise_error(JWT::VerificationKeyError, 'Provided JWKs do not support one of the specified algorithms: RS256')
      end

      context 'when the keys include JWKs for other algorithms' do
        let(:es256_jwk) { JWT::JWK.new(test_pkey('ec256-private.pem'), alg: 'ES256') }
        let(:es256_token) { JWT.encode(payload, es256_jwk.signing_key, 'ES256') }

        it 'verifies the signature with the JWK for the algorithm of the token' do
          keys = [jwk, es256_jwk]

          expect(JWT.decode(token, keys, true, { algorithms: %w[RS256 ES256] }).first).to eq(payload)
          expect(JWT.decode(es256_token, keys, true, { algorithms: %w[RS256 ES256] }).first).to eq(payload)
        end

        it 'verifies the signature with JWKs returned by the key finder' do
          expect(JWT.decode(es256_token, nil, true, { algorithms: %w[RS256 ES256] }) { [jwk, es256_jwk] }.first).to eq(payload)
        end

        it 'verifies the signature with a plain key given next to the JWK' do
          expect(JWT.decode(token, [es256_jwk, test_pkey('rsa-2048-public.pem')], true, { algorithm: 'RS256' }).first).to eq(payload)
        end

        it 'does not verify the signature with a JWK for an algorithm that is not allowed' do
          es256_signed_token = JWT::Token.new(payload: payload, header: { 'alg' => 'RS256' })
                                         .tap { |t| t.sign!(algorithm: 'ES256', key: es256_jwk.signing_key) }
                                         .jwt

          expect do
            JWT.decode(es256_signed_token, [es256_jwk, jwk], true, { algorithm: 'RS256' })
          end.to raise_error(JWT::VerificationError, 'Signature verification failed')
        end
      end

      context 'when the keys include a JWK without an alg' do
        let(:jwk_without_alg) { JWT::JWK.new(test_pkey('rsa-2048-wrong-public.pem')) }

        it 'verifies the signature with the JWK for the algorithm of the token' do
          expect(JWT.decode(token, [jwk_without_alg, jwk], true, { algorithm: 'RS256' }).first).to eq(payload)
        end

        it 'verifies the signature with JWKs returned by the key finder' do
          expect(JWT.decode(token, nil, true, { algorithm: 'RS256' }) { [jwk_without_alg, jwk] }.first).to eq(payload)
        end

        it 'raises JWT::JWKError when no other key is given' do
          expect do
            JWT.decode(token, jwk_without_alg, true, { algorithm: 'RS256' })
          end.to raise_error(JWT::JWKError, 'Could not resolve the JWA, the "alg" parameter is missing')
        end
      end
    end

    context 'when a public key in PEM is one of the keys and HMAC is allowed' do
      let(:rsa_key) { test_pkey('rsa-2048-private.pem') }
      let(:public_pem) { rsa_key.public_key.to_pem }
      let(:algorithms) { %w[RS256 HS256] }
      let(:hmac_token_signed_with_pem) do
        signing_input = [{ 'alg' => 'HS256' }, { 'admin' => true }].map { |part| JWT::Base64.url_encode(JWT::JSON.generate(part)) }.join('.')
        "#{signing_input}.#{JWT::Base64.url_encode(OpenSSL::HMAC.digest('SHA256', public_pem, signing_input))}"
      end

      it 'decodes an RS256 token' do
        token = JWT.encode({ 'sub' => 'alice' }, rsa_key, 'RS256')
        expect(JWT.decode(token, [public_pem, rsa_key.public_key], true, { algorithms: algorithms }).first).to eq('sub' => 'alice')
      end

      %i[pem_first pem_last pem_only].each do |arrangement|
        it "rejects an HS256 token signed with the PEM as the secret (#{arrangement})" do
          keys = { pem_first: [public_pem, rsa_key.public_key], pem_last: [rsa_key.public_key, public_pem], pem_only: public_pem }.fetch(arrangement)

          expect do
            JWT.decode(hmac_token_signed_with_pem, keys, true, { algorithms: algorithms })
          end.to raise_error(JWT::VerificationKeyError)
        end
      end
    end

    context 'when encoded payload is used to extract key through find_key' do
      it 'should be able to find a key using the block passed to decode' do
        keys = { secret: secret }
        token = JWT.encode({ key: 'secret' }, secret, 'HS256')

        expect do
          JWT.decode(token, nil, true, { algorithm: 'HS256' }) do |_headers, payload|
            keys[payload['key'].to_sym]
          end
        end.not_to raise_error
      end

      it 'should be able to verify signature when block returns multiple keys' do
        iss = 'My_Awesome_Company'
        iss_payload = { data: 'data', iss: iss }

        secrets = { iss => ['hmac_secret2', secret] }

        token = JWT.encode(iss_payload, secret, 'HS256')

        expect do
          JWT.decode(token, nil, true, { iss: iss, verify_iss: true, algorithm: 'HS256' }) do |_headers, payload|
            secrets[payload['iss']]
          end
        end.not_to raise_error
      end

      it 'should be able to find a key using the block passed to decode with iss verification' do
        iss = 'My_Awesome_Company'
        iss_payload = { data: 'data', iss: iss }

        secrets = { iss => secret }

        token = JWT.encode(iss_payload, secret, 'HS256')

        expect do
          JWT.decode(token, nil, true, { iss: iss, verify_iss: true, algorithm: 'HS256' }) do |_headers, payload|
            secrets[payload['iss']]
          end
        end.not_to raise_error
      end

      it 'should be able to verify signature when block returns multiple keys with iss verification' do
        iss = 'My_Awesome_Company'
        iss_payload = { data: 'data', iss: iss }

        secrets = { iss => ['hmac_secret2', secret] }

        token = JWT.encode(iss_payload, secret, 'HS256')

        expect do
          JWT.decode(token, nil, true, { iss: iss, verify_iss: true, algorithm: 'HS256' }) do |_headers, payload|
            secrets[payload['iss']]
          end
        end.not_to raise_error
      end

      it 'should be able to find a key using a block with multiple issuers' do
        issuers = %w[My_Awesome_Company1 My_Awesome_Company2]
        iss_payload = { data: 'data', iss: issuers.first }

        secrets = { issuers.first => secret, issuers.last => 'hmac_secret2' }

        token = JWT.encode(iss_payload, secret, 'HS256')

        expect do
          JWT.decode(token, nil, true, { iss: issuers, verify_iss: true, algorithm: 'HS256' }) do |_headers, payload|
            secrets[payload['iss']]
          end
        end.not_to raise_error
      end

      it 'should be able to verify signature when block returns multiple keys with multiple issuers' do
        issuers = %w[My_Awesome_Company1 My_Awesome_Company2]
        iss_payload = { data: 'data', iss: issuers.first }

        secrets = { issuers.first => [secret, 'hmac_secret1'], issuers.last => 'hmac_secret2' }

        token = JWT.encode(iss_payload, secret, 'HS256')

        expect do
          JWT.decode(token, nil, true, { iss: issuers, verify_iss: true, algorithm: 'HS256' }) do |_headers, payload|
            secrets[payload['iss']]
          end
        end.not_to raise_error
      end
    end

    context 'algorithm' do
      it 'should raise JWT::IncorrectAlgorithm on mismatch' do
        token = JWT.encode(payload, secret, 'HS256')

        expect do
          JWT.decode(token, secret, true, algorithm: 'HS384')
        end.to raise_error(JWT::IncorrectAlgorithm)

        expect do
          JWT.decode(token, secret, true, algorithm: 'HS256')
        end.not_to raise_error
      end

      it 'should raise JWT::IncorrectAlgorithm on mismatch prior to kid public key network call' do
        token = JWT.encode(payload, rsa_private, 'RS256')

        expect do
          JWT.decode(token, nil, true, { algorithms: ['RS384'] }) do |_, _|
            # unsuccessful keyfinder public key network call here
          end
        end.to raise_error(JWT::IncorrectAlgorithm)

        expect do
          JWT.decode(token, nil, true, { 'algorithms' => ['RS384'] }) do |_, _|
            # unsuccessful keyfinder public key network call here
          end
        end.to raise_error(JWT::IncorrectAlgorithm)
      end

      it 'raises error when keyfinder does not find anything' do
        token = JWT.encode(payload, 'secret', 'HS256')

        expect do
          JWT.decode(token, nil, true, algorithm: 'HS256') do
            nil
          end
        end.to raise_error(JWT::SignatureError, 'No verification key available')
      end

      it 'should raise JWT::IncorrectAlgorithm when algorithms array does not contain algorithm' do
        token = JWT.encode(payload, secret, 'HS512')

        expect do
          JWT.decode(token, secret, true, algorithms: ['HS384'])
        end.to raise_error(JWT::IncorrectAlgorithm)

        expect do
          JWT.decode(token, secret, true, 'algorithms' => ['HS384'])
        end.to raise_error(JWT::IncorrectAlgorithm)

        expect do
          JWT.decode(token, secret, true, algorithms: %w[HS512 HS384])
        end.not_to raise_error

        expect do
          JWT.decode(token, secret, true, 'algorithms' => %w[HS512 HS384])
        end.not_to raise_error
      end

      context 'no algorithm provided' do
        it 'should use the default decode algorithm' do
          token = JWT.encode(payload, secret)

          jwt_payload, header = JWT.decode(token, secret)

          expect(header['alg']).to eq('HS256')
          expect(jwt_payload).to eq(payload)
        end
      end

      context 'token is missing algorithm' do
        it 'should raise JWT::IncorrectAlgorithm' do
          expect do
            JWT.decode('e30K.e30K.e30K')
          end.to raise_error(JWT::IncorrectAlgorithm)
        end

        context 'invalid header format' do
          it 'should raise JWT::MalformedTokenError' do
            expect do
              JWT.decode('W10.e30K.e30K')
            end.to raise_error(JWT::MalformedTokenError)
          end
        end

        context 'invalid 2-segment header format' do
          it 'should raise JWT::MalformedTokenError' do
            expect do
              JWT.decode('WyJIUzI1NiJd.e30K')
            end.to raise_error(JWT::MalformedTokenError, 'Token header not a JSON object')
          end
        end

        context 'invalid 3-segment header format' do
          it 'should raise JWT::MalformedTokenError when verifying' do
            expect do
              JWT.decode('W10.e30K.e30K', 'secret', true, algorithm: 'HS256')
            end.to raise_error(JWT::MalformedTokenError, 'Token header not a JSON object')
          end

          it 'should raise JWT::MalformedTokenError when not verifying' do
            expect do
              JWT.decode('W10.e30K.e30K', nil, false)
            end.to raise_error(JWT::MalformedTokenError, 'Token header not a JSON object')
          end
        end

        context '2-segment token' do
          it 'should raise JWT::IncorrectAlgorithm' do
            expect do
              JWT.decode('e30K.e30K.')
            end.to raise_error(JWT::IncorrectAlgorithm)
          end
        end
      end
    end

    context 'issuer claim' do
      let(:iss) { 'ruby-jwt-gem' }

      let(:token) do
        iss_payload = payload.merge(iss: iss)
        JWT.encode(iss_payload, secret)
      end

      it 'if verify_iss is set to false (default option) should not raise JWT::InvalidIssuerError' do
        expect do
          JWT.decode(token, secret, true, iss: iss, algorithm: 'HS256')
        end.not_to raise_error
      end

      context 'when verify_iss is set to true and no issues given' do
        let(:long_secret) { 'a' * 32 }
        let(:token) { JWT.encode(payload.merge(iss: iss), long_secret) }

        it 'does not raise and prints a deprecation warning' do
          JWT.configuration.deprecation_warnings = :warn

          expect do
            JWT.decode(token, long_secret, true, verify_iss: true, algorithm: 'HS256')
          end.to output(/\[DEPRECATION WARNING\] verify_iss is enabled without the iss option, so the iss claim is not checked/).to_stderr
        end
      end

      context 'when verify_iss is set to true and iss is nil or false' do
        it 'raises JWT::InvalidIssuerError when iss is nil' do
          expect do
            JWT.decode(token, secret, true, verify_iss: true, iss: nil, algorithm: 'HS256')
          end.to raise_error(JWT::InvalidIssuerError)
        end

        it 'raises JWT::InvalidIssuerError when iss is passed as a string key with nil' do
          expect do
            JWT.decode(token, secret, true, 'verify_iss' => true, 'iss' => nil, 'algorithm' => 'HS256')
          end.to raise_error(JWT::InvalidIssuerError)
        end

        it 'raises JWT::InvalidIssuerError when iss is false even if the payload has iss: false' do
          false_iss_token = JWT.encode(payload.merge(iss: false), secret)

          expect do
            JWT.decode(false_iss_token, secret, true, verify_iss: true, iss: false, algorithm: 'HS256')
          end.to raise_error(JWT::InvalidIssuerError)
        end

        it 'prints no deprecation warning when iss is explicitly nil' do
          JWT.configuration.deprecation_warnings = :warn
          long_secret = 'a' * 32
          long_token = JWT.encode(payload.merge(iss: iss), long_secret)

          expect do
            expect do
              JWT.decode(long_token, long_secret, true, verify_iss: true, iss: nil, algorithm: 'HS256')
            end.to raise_error(JWT::InvalidIssuerError)
          end.not_to output.to_stderr
        end
      end
    end

    context 'audience claim' do
      let(:token) { JWT.encode(payload, secret) }

      context 'when verify_aud is set to true and no audience given' do
        let(:long_secret) { 'a' * 32 }
        let(:token) { JWT.encode(payload, long_secret) }

        it 'does not raise and prints a deprecation warning' do
          JWT.configuration.deprecation_warnings = :warn

          expect do
            JWT.decode(token, long_secret, true, verify_aud: true, algorithm: 'HS256')
          end.to output(/\[DEPRECATION WARNING\] verify_aud is enabled without the aud option, so the aud claim is not checked/).to_stderr
        end
      end

      context 'when verify_aud is set to true and aud is nil or false' do
        it 'raises JWT::InvalidAudError when aud is nil' do
          expect do
            JWT.decode(token, secret, true, verify_aud: true, aud: nil, algorithm: 'HS256')
          end.to raise_error(JWT::InvalidAudError)
        end

        it 'raises JWT::InvalidAudError when aud is false even if the payload has aud: false' do
          false_aud_token = JWT.encode(payload.merge(aud: false), secret)

          expect do
            JWT.decode(false_aud_token, secret, true, verify_aud: true, aud: false, algorithm: 'HS256')
          end.to raise_error(JWT::InvalidAudError)
        end
      end
    end

    context 'subject claim' do
      let(:token) { JWT.encode(payload.merge(sub: 'alice'), secret) }

      context 'when verify_sub is set to true and no subject given' do
        let(:long_secret) { 'a' * 32 }
        let(:token) { JWT.encode(payload.merge(sub: 'alice'), long_secret) }

        it 'does not raise and prints a deprecation warning' do
          JWT.configuration.deprecation_warnings = :warn

          expect do
            JWT.decode(token, long_secret, true, verify_sub: true, algorithm: 'HS256')
          end.to output(/\[DEPRECATION WARNING\] verify_sub is enabled without the sub option, so the sub claim is not checked/).to_stderr
        end
      end

      context 'when verify_sub is set to true and sub is nil or false' do
        it 'raises JWT::InvalidSubError when sub is nil' do
          expect do
            JWT.decode(token, secret, true, verify_sub: true, sub: nil, algorithm: 'HS256')
          end.to raise_error(JWT::InvalidSubError)
        end

        it 'raises JWT::InvalidSubError when sub is false even if the payload has sub: "false" or false' do
          ['false', false].each do |claim_value|
            false_sub_token = JWT.encode(payload.merge(sub: claim_value), secret)

            expect do
              JWT.decode(false_sub_token, secret, true, verify_sub: true, sub: false, algorithm: 'HS256')
            end.to raise_error(JWT::InvalidSubError)
          end
        end
      end
    end

    context 'when the payload is not a JSON object' do
      let(:token) { JWT::Token.new(payload: payload).tap { |t| t.sign!(algorithm: 'HS256', key: secret) }.jwt }

      [['x'], 42, nil, 'string'].each do |non_object_payload|
        context "when the payload is #{non_object_payload.inspect}" do
          let(:payload) { non_object_payload }

          it 'decodes the payload when no claim needs a JSON object' do
            expect(JWT.decode(token, secret, true, algorithm: 'HS256')).to eq([payload, { 'alg' => 'HS256' }])
          end

          it 'raises JWT::InvalidIssuerError when the issuer is verified' do
            expect { JWT.decode(token, secret, true, algorithm: 'HS256', verify_iss: true, iss: 'me') }.to raise_error(JWT::InvalidIssuerError, 'Invalid issuer. Expected ["me"], received <none>')
          end

          it 'raises JWT::InvalidAudError when the audience is verified' do
            expect { JWT.decode(token, secret, true, algorithm: 'HS256', verify_aud: true, aud: 'me') }.to raise_error(JWT::InvalidAudError, 'Invalid audience. Expected me, received <none>')
          end

          it 'raises JWT::InvalidSubError when the subject is verified' do
            expect { JWT.decode(token, secret, true, algorithm: 'HS256', verify_sub: true, sub: 'me') }.to raise_error(JWT::InvalidSubError, 'Invalid subject. Expected me, received <none>')
          end

          it 'raises JWT::InvalidJtiError when the jti is verified' do
            expect { JWT.decode(token, secret, true, algorithm: 'HS256', verify_jti: true) }.to raise_error(JWT::InvalidJtiError, 'Missing jti')
          end

          it 'raises JWT::InvalidIssuerError without calling an issuer Proc' do
            expect { JWT.decode(token, secret, true, algorithm: 'HS256', verify_iss: true, iss: ->(iss) { iss.start_with?('me') }) }.to raise_error(JWT::InvalidIssuerError, /received <none>/)
          end

          it 'raises JWT::InvalidJtiError without calling a jti validator that takes the payload' do
            expect { JWT.decode(token, secret, true, algorithm: 'HS256', verify_jti: ->(_jti, payload) { payload['iat'] }) }.to raise_error(JWT::InvalidJtiError, 'Missing jti')
          end

          it 'raises JWT::MissingRequiredClaim when a claim is required' do
            expect { JWT.decode(token, secret, true, algorithm: 'HS256', required_claims: ['exp']) }.to raise_error(JWT::MissingRequiredClaim, 'Missing required claim exp')
          end
        end
      end

      %w[iss aud sub].each do |claim|
        context "when the payload is the String #{claim.inspect}" do
          let(:payload) { claim }

          it "raises when the #{claim} claim is verified against #{claim.inspect}" do
            expect { JWT.decode(token, secret, true, algorithm: 'HS256', "verify_#{claim}": true, claim.to_sym => claim) }.to raise_error(JWT::ClaimValidationError, /received <none>/)
          end
        end
      end
    end

    context 'when a verified claim is missing' do
      let(:token) { JWT.encode({ data: 'test' }, secret, 'HS256') }

      it 'raises JWT::InvalidIssuerError when nil is one of the expected issuers' do
        expect { JWT.decode(token, secret, true, algorithm: 'HS256', verify_iss: true, iss: [nil]) }.to raise_error(JWT::InvalidIssuerError, 'Invalid issuer. Expected [nil], received <none>')
      end

      it 'raises JWT::InvalidIssuerError without calling an issuer Proc' do
        expect { JWT.decode(token, secret, true, algorithm: 'HS256', verify_iss: true, iss: ->(iss) { iss.start_with?('me') }) }.to raise_error(JWT::InvalidIssuerError, /received <none>/)
      end

      it 'raises JWT::InvalidSubError when the expected subject is blank' do
        expect { JWT.decode(token, secret, true, algorithm: 'HS256', verify_sub: true, sub: '') }.to raise_error(JWT::InvalidSubError, 'Invalid subject. Expected , received <none>')
      end
    end

    context 'when the issuer is not a String' do
      let(:token) { JWT.encode({ iss: 42 }, secret, 'HS256') }

      it 'decodes the token when the expected issuer is the same value' do
        expect(JWT.decode(token, secret, true, algorithm: 'HS256', verify_iss: true, iss: 42).first).to eq('iss' => 42)
      end

      it 'raises JWT::InvalidIssuerError without calling an issuer Proc' do
        expect { JWT.decode(token, secret, true, algorithm: 'HS256', verify_iss: true, iss: ->(iss) { iss.start_with?('me') }) }.to raise_error(JWT::InvalidIssuerError, /received 42\z/)
      end
    end

    context 'when the audience is [nil]' do
      let(:token) { JWT.encode({ aud: [nil] }, secret, 'HS256') }

      it 'raises JWT::InvalidAudError when nil is one of the expected audiences' do
        expect { JWT.decode(token, secret, true, algorithm: 'HS256', verify_aud: true, aud: [nil]) }.to raise_error(JWT::InvalidAudError)
      end
    end

    context 'claim verification order' do
      let(:token) { JWT.encode({ nbf: Time.now.to_i + 100 }, 'secret') }

      context 'when two claims are invalid' do
        it 'depends on the order of the parameters what error is raised' do
          expect { JWT.decode(token, 'secret', true, { verify_jti: true, verify_not_before: true }) }.to raise_error(JWT::ImmatureSignature, 'Signature nbf has not been reached')
        end
      end
    end
    context 'when the options use String keys' do
      let(:token) { JWT.encode({ iss: 'issuer', aud: 'audience', sub: 'subject', jti: 'used' }, secret, 'HS256') }

      [
        [{ 'verify_iss' => true, 'iss' => 'other' }, JWT::InvalidIssuerError],
        [{ 'verify_aud' => true, 'aud' => 'other' }, JWT::InvalidAudError],
        [{ 'verify_sub' => true, 'sub' => 'other' }, JWT::InvalidSubError],
        [{ 'verify_jti' => ->(jti) { jti != 'used' } }, JWT::InvalidJtiError],
        [{ 'required_claims' => ['exp'] }, JWT::MissingRequiredClaim]
      ].each do |options, error|
        it "raises #{error} when given #{options.keys.join(' and ')}" do
          expect { JWT.decode(token, secret, true, { 'algorithm' => 'HS256' }.merge(options)) }.to raise_error(error)
        end
      end

      it 'decodes the token when the claims match' do
        options = {
          'algorithm' => 'HS256',
          'verify_iss' => true, 'iss' => 'issuer',
          'verify_aud' => true, 'aud' => 'audience',
          'verify_sub' => true, 'sub' => 'subject',
          'verify_jti' => ->(jti) { jti == 'used' },
          'required_claims' => ['jti']
        }

        expect(JWT.decode(token, secret, true, options).first).to eq('iss' => 'issuer', 'aud' => 'audience', 'sub' => 'subject', 'jti' => 'used')
      end

      it 'uses the Symbol key over the same key as a String' do
        options = { 'algorithm' => 'HS256', 'verify_aud' => true, 'aud' => 'audience' }.merge(aud: 'other')

        expect { JWT.decode(token, secret, true, options) }.to raise_error(JWT::InvalidAudError)
      end

      it 'overrides the configured defaults' do
        expect { JWT.decode(token, secret, true, 'algorithms' => ['HS384']) }.to raise_error(JWT::IncorrectAlgorithm)
      end

      it 'raises when JWT::Decode is used directly' do
        decode = JWT::Decode.new(token, secret, true, 'algorithm' => 'HS256', 'verify_iss' => true, 'iss' => 'other')

        expect { decode.decode_segments }.to raise_error(JWT::InvalidIssuerError)
      end

      context 'when the token has expired' do
        let(:token) { JWT.encode({ exp: Time.now.to_i - 10 }, secret, 'HS256') }

        it 'raises JWT::ExpiredSignature by default' do
          expect { JWT.decode(token, secret, true, 'algorithm' => 'HS256') }.to raise_error(JWT::ExpiredSignature)
        end

        it 'skips the expiration check when verify_expiration is false' do
          expect { JWT.decode(token, secret, true, 'algorithm' => 'HS256', 'verify_expiration' => false) }.not_to raise_error
        end

        it 'applies exp_leeway' do
          expect { JWT.decode(token, secret, true, 'algorithm' => 'HS256', 'exp_leeway' => 60) }.not_to raise_error
        end

        it 'uses verify_expiration given as a Symbol over the same key as a String' do
          options = { algorithm: 'HS256', verify_expiration: true }.merge('verify_expiration' => false)

          expect { JWT.decode(token, secret, true, options) }.to raise_error(JWT::ExpiredSignature)
        end

        it 'uses leeway given as a Symbol over the same key as a String' do
          options = { 'algorithm' => 'HS256', 'leeway' => 3600 }.merge(leeway: 0)

          expect { JWT.decode(token, secret, true, options) }.to raise_error(JWT::ExpiredSignature)
        end
      end
    end
  end

  context 'when nil is passed as the token' do
    it 'raises JWT::MalformedTokenError' do
      expect { JWT.decode(nil, nil, true) }.to raise_error(JWT::MalformedTokenError, 'Nil JSON web token')
    end
  end

  context 'a token with no segments' do
    it 'raises JWT::MalformedTokenError' do
      expect { JWT.decode('ThisIsNotAValidJWTToken', nil, true) }.to raise_error(JWT::MalformedTokenError, 'Not enough or too many segments')
    end
  end

  context 'a token with not enough segments' do
    it 'raises JWT::MalformedTokenError' do
      token = JWT.encode('ThisIsNotAValidJWTToken', 'secret').split('.').slice(1, 2).join
      expect { JWT.decode(token, nil, true) }.to raise_error(JWT::MalformedTokenError, 'Not enough or too many segments')
    end
  end

  context 'a token with not too many segments' do
    it 'raises JWT::MalformedTokenError' do
      expect { JWT.decode('ThisIsNotAValidJWTToken.second.third.signature', nil, true) }.to raise_error(JWT::MalformedTokenError, 'Not enough or too many segments')
    end
  end

  context 'a token with invalid Base64 segments' do
    it 'raises JWT::Base64DecodeError' do
      expect { JWT.decode('hello.there.world') }.to raise_error(JWT::Base64DecodeError, 'Invalid base64 encoding')
    end
  end

  context 'a token with an invalid UTF-8 byte sequence' do
    let(:valid_token) { JWT.encode({ 'pay' => 'load' }, 'secret', 'HS256') }

    it 'raises JWT::Base64DecodeError for an invalid byte in the header' do
      token = "\xFF#{valid_token}".dup.force_encoding(Encoding::UTF_8)

      expect { JWT.decode(token, 'secret', true, algorithm: 'HS256') }.to raise_error(JWT::Base64DecodeError, 'Invalid base64 encoding')
      expect { JWT.decode(token, nil, false) }.to raise_error(JWT::Base64DecodeError, 'Invalid base64 encoding')
    end

    it 'raises JWT::Base64DecodeError for an invalid byte in the signature' do
      token = "#{valid_token}\xFF".dup.force_encoding(Encoding::UTF_8)

      expect { JWT.decode(token, 'secret', true, algorithm: 'HS256') }.to raise_error(JWT::Base64DecodeError, 'Invalid base64 encoding')
    end
  end

  context 'a token with two segments but does not require verifying' do
    it 'raises something else than "Not enough or too many segments"' do
      expect { JWT.decode('ThisIsNotAValidJWTToken.second', nil, false) }.to raise_error(JWT::Base64DecodeError, 'Invalid base64 encoding')
    end
  end

  it 'should not verify token even if the payload has claims' do
    head = 'eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9'
    load = 'eyJ1c2VyX2lkIjo1NCwiZXhwIjoxNTA0MzkwODA0fQ'
    sign = 'Skpi6FfYMbZ-DwW9ocyRIosNMdPMAIWRLYxRO68GTQk'

    expect do
      JWT.decode([head, load, sign].join('.'), '', false)
    end.not_to raise_error
  end

  it 'should not raise InvalidPayload exception if payload is an array' do
    expect do
      JWT.encode(%w[my payload], 'secret')
    end.not_to raise_error
  end

  it 'should encode string payloads' do
    expect do
      JWT.encode('Hello World', 'secret')
    end.not_to raise_error
  end

  context 'when the alg value is given as a header parameter' do
    it 'overrides the actual algorithm used' do
      headers = JSON.parse(JWT::Base64.url_decode(JWT.encode('Hello World', 'secret', 'HS256', { alg: 'HS123' }).split('.').first))
      expect(headers['alg']).to eq('HS123')
    end

    it 'should generate the same token' do
      expect(JWT.encode('Hello World', 'secret', 'HS256', { alg: 'HS256' })).to eq(JWT.encode('Hello World', 'secret', 'HS256'))
    end
  end

  context 'algorithm case insensitivity' do
    let(:payload) { { 'a' => 1, 'b' => 'b' } }

    it 'ignores algorithm casing during encode/decode' do
      enc = JWT.encode(payload, 'secret', 'hs256')
      expect(JWT.decode(enc, 'secret')).to eq([payload, { 'alg' => 'HS256' }])

      enc = JWT.encode(payload, rsa_private, 'rs512')
      expect(JWT.decode(enc, rsa_public, true, algorithm: 'RS512')).to eq([payload, { 'alg' => 'RS512' }])

      enc = JWT.encode(payload, rsa_private, 'RS512')
      expect(JWT.decode(enc, rsa_public, true, algorithm: 'rs512')).to eq([payload, { 'alg' => 'RS512' }])
    end

    it 'raises error for invalid algorithm' do
      expect do
        JWT.encode(payload, '', 'xyz')
      end.to raise_error(JWT::EncodeError)
    end

    context 'when deprecation warnings are printed' do
      let(:hmac_secret) { 'a' * 32 }
      let(:lowercase_alg_token) do
        signing_input = "#{JWT::Base64.url_encode('{"alg":"hs256"}')}.#{JWT::Base64.url_encode(JWT::JSON.generate(payload))}"
        "#{signing_input}.#{JWT::Base64.url_encode(OpenSSL::HMAC.digest('SHA256', hmac_secret, signing_input))}"
      end

      before { JWT.configuration.deprecation_warnings = :warn }

      it 'decodes a token whose alg header is in another case and prints a deprecation warning' do
        expect do
          expect(JWT.decode(lowercase_alg_token, hmac_secret, true, algorithm: 'HS256')).to eq([payload, { 'alg' => 'hs256' }])
        end.to output(/\[DEPRECATION WARNING\] The alg header hs256 only matches HS256 when the case is ignored/).to_stderr
      end

      it 'prints no warning when the signature does not verify' do
        expect do
          expect { JWT.decode(lowercase_alg_token, 'b' * 32, true, algorithm: 'HS256') }.to raise_error(JWT::VerificationError)
        end.not_to output.to_stderr
      end

      it 'prints no warning when the alg header only matches with Unicode case folding' do
        signing_input = "#{JWT::Base64.url_encode(JWT::JSON.generate('alg' => "h\u017F256"))}.#{JWT::Base64.url_encode(JWT::JSON.generate(payload))}"
        token = "#{signing_input}.#{JWT::Base64.url_encode(OpenSSL::HMAC.digest('SHA256', hmac_secret, signing_input))}"

        expect do
          expect(JWT::EncodedToken.new(token).valid_signature?(algorithm: 'HS256', key: hmac_secret)).to be(true)
        end.not_to output.to_stderr
      end

      it 'prints no warning when only the given algorithm is in another case' do
        token = JWT.encode(payload, hmac_secret, 'HS256')

        expect { JWT.decode(token, hmac_secret, true, algorithm: 'hs256') }.not_to output.to_stderr
      end

      it 'prints a deprecation warning when the key is a JWK' do
        jwk = JWT::JWK.new(hmac_secret, alg: 'HS256')

        expect do
          expect(JWT::EncodedToken.new(lowercase_alg_token).valid_signature?(algorithm: 'HS256', key: jwk)).to be(true)
        end.to output(/\[DEPRECATION WARNING\] The alg header hs256 only matches HS256 when the case is ignored/).to_stderr
      end

      it 'prints no warning when the alg header names another allowed algorithm' do
        signing_input = "#{JWT::Base64.url_encode('{"alg":"HS512"}')}.#{JWT::Base64.url_encode(JWT::JSON.generate(payload))}"
        token = "#{signing_input}.#{JWT::Base64.url_encode(OpenSSL::HMAC.digest('SHA256', hmac_secret, signing_input))}"

        expect do
          expect(JWT::EncodedToken.new(token).valid_signature?(algorithm: %w[HS256 HS512], key: hmac_secret)).to be(true)
        end.not_to output.to_stderr
      end

      it 'prints no warning when a custom algorithm accepts another name for itself' do
        aliased_hs256 = Module.new do
          extend JWT::JWA::SigningAlgorithm

          def self.alg
            'HS256'
          end

          def self.valid_alg?(name)
            %w[HS256 HMAC-SHA256].include?(name)
          end

          def self.verify(data:, signature:, verification_key:)
            signature == OpenSSL::HMAC.digest('SHA256', verification_key, data)
          end
        end
        signing_input = "#{JWT::Base64.url_encode('{"alg":"HMAC-SHA256"}')}.#{JWT::Base64.url_encode(JWT::JSON.generate(payload))}"
        token = "#{signing_input}.#{JWT::Base64.url_encode(OpenSSL::HMAC.digest('SHA256', hmac_secret, signing_input))}"

        expect do
          expect(JWT::EncodedToken.new(token).valid_signature?(algorithm: aliased_hs256, key: hmac_secret)).to be(true)
        end.not_to output.to_stderr
      end

      it 'prints no warning for a forged token that names an algorithm the key is too short for' do
        signing_input = "#{JWT::Base64.url_encode('{"alg":"HS512"}')}.#{JWT::Base64.url_encode(JWT::JSON.generate(payload))}"
        forged_token = "#{signing_input}.#{JWT::Base64.url_encode('x' * 64)}"

        expect do
          expect { JWT.decode(forged_token, hmac_secret, true, algorithms: %w[HS256 HS512]) }.to raise_error(JWT::VerificationError)
        end.not_to output.to_stderr
      end
    end
  end

  describe '::JWT.decode with verify_iat parameter' do
    let!(:time_now) { Time.now }
    let(:token) { JWT.encode({ pay: 'load', iat: time_now.to_i + 1 }, 'secret', 'HS256') }

    before { allow(Time).to receive(:now) { time_now } }

    it 'leaves iat unverified by default' do
      expect(JWT.decode(token, 'secret', true)).to be_an(Array)
    end

    it 'verifies iat when the option is given' do
      expect { JWT.decode(token, 'secret', true, verify_iat: true) }.to raise_error(JWT::InvalidIatError, 'Invalid iat')
    end

    it 'passes the leeway on to the iat verification' do
      expect(JWT.decode(token, 'secret', true, verify_iat: { leeway: 1 })).to be_an(Array)
    end
  end

  describe '::JWT.decode with x5c parameter' do
    let(:alg) { 'RS256' }
    let(:root_certificates) { [instance_double('OpenSSL::X509::Certificate')] }
    let(:key_finder) { instance_double('::JWT::X5cKeyFinder') }

    before do
      expect(JWT::X5cKeyFinder).to receive(:new).with(root_certificates, nil).and_return(key_finder)
      expect(key_finder).to receive(:from).and_return(rsa_public)
    end
    let(:encoded_token) { JWT.encode(payload, rsa_private, alg) }

    subject(:decoded_token) { JWT.decode(encoded_token, nil, true, algorithm: alg, x5c: { root_certificates: root_certificates }) }

    it 'calls X5cKeyFinder#from to verify the signature and return the payload' do
      jwt_payload, header = decoded_token

      expect(header['alg']).to eq(alg)
      expect(jwt_payload).to eq(payload)
    end
  end

  describe 'when keyfinder given with 1 argument' do
    let(:token) { JWT.encode(payload, 'HS256', 'HS256') }
    it 'decodes the token' do
      expect(JWT.decode(token, nil, true, algorithm: 'HS256') { |header| header['alg'] }).to include(payload)
    end
  end

  describe 'when keyfinder given with 2 arguments' do
    let(:token) { JWT.encode(payload, payload['user_id'], 'HS256') }
    it 'decodes the token' do
      expect(JWT.decode(token, nil, true, algorithm: 'HS256') { |_header, payload| payload['user_id'] }).to include(payload)
    end
  end

  describe 'when keyfinder given with 3 arguments' do
    let(:token) { JWT.encode(payload, 'HS256', 'HS256') }
    it 'decodes the token but does not pass the payload' do
      expect(JWT.decode(token, nil, true, algorithm: 'HS256') do |header, token_payload, nothing|
        expect(token_payload).to eq(nil) # This behaviour is not correct, the payload should be available in the keyfinder
        expect(nothing).to eq(nil)
        header['alg']
      end).to include(payload)
    end
  end

  describe 'when none token is and decoding without key and with verification' do
    let(:none_token) { JWT.encode(payload, nil, 'none') }
    it 'decodes the token' do
      expect(JWT.decode(none_token, nil, true, algorithms: 'none')).to eq([payload, { 'alg' => 'none' }])
    end
  end

  describe 'when none token is decoded with a key given' do
    let(:none_token) { JWT.encode(payload, nil, 'none') }
    it 'decodes the token' do
      expect(JWT.decode(none_token, 'key', true, algorithms: 'none')).to eq([payload, { 'alg' => 'none' }])
    end
  end

  describe 'when none token is decoded without verify' do
    let(:none_token) { JWT.encode(payload, nil, 'none') }
    it 'decodes the token' do
      expect(JWT.decode(none_token, 'key', false)).to eq([payload, { 'alg' => 'none' }])
    end
  end

  context 'when token ends with a newline char' do
    let(:token) { "#{JWT.encode(payload, 'secret', 'HS256')}\n" }
    it 'raises an error' do
      expect { JWT.decode(token, 'secret', true, algorithm: 'HS256') }.to raise_error(JWT::Base64DecodeError, 'Invalid base64 encoding')
    end
  end

  context 'when token ends with a newline char and strict_decoding enabled' do
    let(:token) { "#{JWT.encode(payload, 'secret', 'HS256')}\n" }
    before do
      JWT.configuration.strict_base64_decoding = true
    end

    it 'raises JWT::Base64DecodeError' do
      expect { JWT.decode(token, 'secret', true, algorithm: 'HS256') }.to raise_error(JWT::Base64DecodeError, 'Invalid base64 encoding')
    end
  end

  context 'when strict_base64url is given' do
    let(:padded_token) { "#{JWT.encode(payload, secret, 'HS256')}=" }

    it 'rejects a padded token' do
      expect { JWT.decode(padded_token, secret, true, algorithm: 'HS256', strict_base64url: true) }.to raise_error(JWT::Base64DecodeError)
    end

    it 'accepts strict_base64url as a string key' do
      expect { JWT.decode(padded_token, secret, true, 'algorithm' => 'HS256', 'strict_base64url' => true) }.to raise_error(JWT::Base64DecodeError)
    end

    it 'uses strict_base64url given as a Symbol over the same key as a String' do
      options = { algorithm: 'HS256', strict_base64url: true }.merge('strict_base64url' => false)

      expect { JWT.decode(padded_token, secret, true, options) }.to raise_error(JWT::Base64DecodeError)
    end

    it 'accepts a padded token by default' do
      expect(JWT.decode(padded_token, secret, true, algorithm: 'HS256').first).to eq(payload)
    end

    it 'accepts an unpadded token' do
      token = JWT.encode(payload, secret, 'HS256')
      expect(JWT.decode(token, secret, true, algorithm: 'HS256', strict_base64url: true).first).to eq(payload)
    end
  end

  context 'when multiple algorithms given' do
    let(:token) { JWT.encode(payload, 'secret', 'HS256') }

    it 'starts trying with the algorithm referred in the header' do
      allow(JWT::JWA::Rsa).to receive(:verify)
      JWT.decode(token, 'secret', true, algorithm: %w[RS512 HS256])
      expect(JWT::JWA::Rsa).not_to have_received(:verify)
    end
  end

  context 'when keyfinder resolves to multiple keys and multiple algorithms given' do
    let(:ec_private) { test_pkey('ec256-private.pem') }
    let(:ec_private_v2) { test_pkey('ec256-private-v2.pem') }
    let(:hmac_key) { 'a-shared-hmac-key' }

    let(:iss_key_mappings) do
      {
        'ES256' => [test_pkey('ec256-public-v2.pem'), test_pkey('ec256-public.pem')],
        'HS256' => hmac_key
      }
    end

    context 'with issue with ES256 keys' do
      it 'tries until the first match' do
        token = JWT.encode(payload, ec_private, 'ES256', 'iss' => 'ES256')
        result = JWT.decode(token, nil, true, algorithm: %w[ES256 HS256]) do |header, _|
          iss_key_mappings[header['iss']]
        end

        expect(result).to include(payload)
      end

      it 'tries until the first match' do
        token = JWT.encode(payload, ec_private_v2, 'ES256', 'iss' => 'ES256')
        result = JWT.decode(token, nil, true, algorithm: %w[ES256 HS256]) do |header, _|
          iss_key_mappings[header['iss']]
        end

        expect(result).to include(payload)
      end
    end

    context 'with issue with HS256 keys' do
      it 'tries until the first match' do
        token = JWT.encode(payload, hmac_key, 'HS256', 'iss' => 'HS256')
        result = JWT.decode(token, nil, true, algorithm: %w[ES256 HS256]) do |header, _|
          iss_key_mappings[header['iss']]
        end

        expect(result).to include(payload)
      end
    end
  end

  context 'when the crit header lists an extension' do
    let(:token) { JWT.encode(payload, secret, 'HS256', { crit: ['urn:example:must-understand'], 'urn:example:must-understand' => true }) }

    it 'decodes the token when known_crit is not given' do
      expect(JWT.decode(token, secret, true, algorithm: 'HS256').first).to eq(payload)
    end

    it 'decodes the token when known_crit lists the extension' do
      expect(JWT.decode(token, secret, true, algorithm: 'HS256', known_crit: ['urn:example:must-understand']).first).to eq(payload)
    end

    it 'raises JWT::InvalidCritError when known_crit does not list the extension' do
      expect do
        JWT.decode(token, secret, true, algorithm: 'HS256', known_crit: [])
      end.to raise_error(JWT::InvalidCritError, 'Crit header contains unknown extensions: urn:example:must-understand')
    end

    it 'accepts known_crit as a string key' do
      expect { JWT.decode(token, secret, true, 'algorithm' => 'HS256', 'known_crit' => []) }.to raise_error(JWT::InvalidCritError)
    end

    it 'checks the signature before the crit header' do
      expect { JWT.decode(token, 'wrong secret', true, algorithm: 'HS256', known_crit: []) }.to raise_error(JWT::VerificationError)
    end

    it 'checks the crit header before the payload claims' do
      expired = JWT.encode(payload.merge('exp' => Time.now.to_i - 10), secret, 'HS256', { crit: ['urn:example:must-understand'] })

      expect { JWT.decode(expired, secret, true, algorithm: 'HS256', known_crit: []) }.to raise_error(JWT::InvalidCritError)
    end

    it 'does not check the crit header when the token is not verified' do
      expect(JWT.decode(token, nil, false, known_crit: []).first).to eq(payload)
    end

    it 'does not check the crit header when known_crit is nil' do
      expect(JWT.decode(token, secret, true, algorithm: 'HS256', known_crit: nil).first).to eq(payload)
    end

    context 'when the payload is not base64url-encoded' do
      def unencoded_token(crit)
        header = JWT::Base64.url_encode(JWT::JSON.generate('alg' => 'HS256', 'b64' => false, 'crit' => crit))
        unencoded_payload = JWT::JSON.generate('pay' => 'load')
        signature = JWT::Base64.url_encode(OpenSSL::HMAC.digest('SHA256', secret, "#{header}.#{unencoded_payload}"))
        [header, unencoded_payload, signature].join('.')
      end

      it 'accepts b64 without listing it in known_crit' do
        expect(JWT.decode(unencoded_token(['b64']), secret, true, algorithm: 'HS256', known_crit: []).first).to eq('pay' => 'load')
      end

      it 'rejects an unknown extension listed next to b64' do
        expect do
          JWT.decode(unencoded_token(%w[b64 urn:example:must-understand]), secret, true, algorithm: 'HS256', known_crit: [])
        end.to raise_error(JWT::InvalidCritError, 'Crit header contains unknown extensions: urn:example:must-understand')
      end

      context 'when the payload and signature are empty' do
        let(:header) { JWT::Base64.url_encode(JWT::JSON.generate('alg' => 'none', 'b64' => false, 'crit' => ['b64'])) }

        ['..', '.'].each do |suffix|
          it "raises JWT::MalformedTokenError when decoding a #{suffix.count('.') + 1}-segment token" do
            empty_token = "#{header}#{suffix}"

            expect { JWT.decode(empty_token, nil, true, algorithms: ['none']) }.to raise_error(JWT::MalformedTokenError, 'Encoded payload is empty')
            expect { JWT.decode(empty_token, nil, false) }.to raise_error(JWT::MalformedTokenError, 'Encoded payload is empty')
          end
        end
      end
    end
  end

  context 'when token is missing the alg header' do
    let(:token) { 'e30.eyJ1c2VyX2lkIjoic29tZUB1c2VyLnRsZCJ9.DIKUOt1lwwzWSPBf508IYqk0KzC2PL97OZc6pECzE1I' }

    it 'raises JWT::IncorrectAlgorithm error' do
      expect { JWT.decode(token, 'secret', true, algorithm: 'HS256') }.to raise_error(JWT::IncorrectAlgorithm, 'Token is missing alg header')
    end
  end

  context 'when token has null as the alg header' do
    let(:token) { 'eyJhbGciOm51bGx9.eyJwYXkiOiJsb2FkIn0.pizVPWJMK-GUuXXEcQD_faZGnZqz_6wKZpoGO4RdqbY' }
    it 'raises JWT::IncorrectAlgorithm error' do
      expect { JWT.decode(token, 'secret', true, algorithm: 'HS256') }.to raise_error(JWT::IncorrectAlgorithm, 'Token is missing alg header')
    end
  end

  context 'when the alg is invalid' do
    let(:token) { 'eyJhbGciOiJIUzI1NiJ9.eyJwYXkiOiJsb2FkIn0.ZpAhTTtuo-CmbgT6-95NaM_wFckKeyI157baZ29H41o' }

    it 'raises JWT::IncorrectAlgorithm error' do
      expect { JWT.decode(token, 'secret', true, algorithm: 'invalid-HS256') }.to raise_error(JWT::IncorrectAlgorithm, 'Expected a different algorithm')
    end
  end

  context 'when enforce_hmac_key_length is passed to JWT.decode' do
    let(:token) { JWT.encode(payload, 'a' * 32, 'HS256') }

    context 'when deprecation warnings are enabled' do
      before { JWT.configuration.deprecation_warnings = :warn }

      [
        { enforce_hmac_key_length: true },
        { enforce_hmac_key_length: false },
        { 'enforce_hmac_key_length' => true }
      ].each do |option|
        it "prints a deprecation warning and decodes for #{option.inspect}" do
          decoded = nil
          expect do
            decoded = JWT.decode(token, 'a' * 32, true, { algorithm: 'HS256' }.merge(option))
          end.to output("[DEPRECATION WARNING] The enforce_hmac_key_length option of JWT.decode is ignored. Set JWT.configuration.decode.enforce_hmac_key_length instead.\n").to_stderr

          expect(decoded.first).to eq(payload)
        end
      end

      it 'does not print a deprecation warning when enforce_hmac_key_length is not passed' do
        expect do
          JWT.decode(token, 'a' * 32, true, algorithm: 'HS256')
        end.not_to output.to_stderr
      end
    end

    it 'still enforces minimum HMAC key length when set globally' do
      short_token = JWT.encode(payload, 'short', 'HS256')
      JWT.configuration.decode.enforce_hmac_key_length = true

      expect do
        JWT.decode(short_token, 'short', true, algorithm: 'HS256')
      end.to raise_error(JWT::VerificationKeyError, 'HMAC key must be at least 32 bytes for HS256 algorithm')

      expect(JWT.decode(token, 'a' * 32, true, algorithm: 'HS256').first).to eq(payload)
    end
  end

  context 'when algorithm or algorithms is explicitly nil or false' do
    let(:token) { JWT.encode(payload, secret, 'HS256') }

    [
      { algorithm: nil },
      { algorithm: false },
      { 'algorithm' => nil },
      { 'algorithm' => false },
      { algorithms: nil },
      { algorithms: false },
      { 'algorithms' => nil },
      { algorithm: nil, algorithms: nil }
    ].each do |option|
      it "raises JWT::IncorrectAlgorithm instead of falling back to HS256 for #{option.inspect}" do
        expect do
          JWT.decode(token, secret, true, option)
        end.to raise_error(JWT::IncorrectAlgorithm, 'An algorithm must be specified')
      end
    end

    it 'still uses an explicit algorithms list when algorithm is nil' do
      rsa_token = JWT.encode(payload, rsa_private, 'RS256')

      decoded_payload, header = JWT.decode(rsa_token, rsa_public, true, algorithm: nil, algorithms: ['RS256'])

      expect(decoded_payload).to eq(payload)
      expect(header['alg']).to eq('RS256')
    end

    it 'still uses an explicit string-keyed algorithms list when algorithm is nil' do
      rsa_token = JWT.encode(payload, rsa_private, 'RS256')

      decoded_payload, header = JWT.decode(rsa_token, rsa_public, true, 'algorithm' => nil, 'algorithms' => ['RS256'])

      expect(decoded_payload).to eq(payload)
      expect(header['alg']).to eq('RS256')
    end
  end
end
