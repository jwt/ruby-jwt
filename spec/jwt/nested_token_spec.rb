# frozen_string_literal: true

RSpec.describe JWT::NestedToken do
  let(:inner_secret) { 'inner_secret_key' }
  let(:outer_secret) { 'outer_secret_key' }
  let(:inner_payload) { { 'user_id' => 123, 'role' => 'admin' } }

  describe '#sign!' do
    subject(:nested_token) { described_class.new(inner_jwt) }

    context 'with HMAC algorithms' do
      let(:inner_jwt) { JWT.encode(inner_payload, inner_secret, 'HS256') }

      it 'requires the outer token to be signed before serialization' do
        expect { nested_token.jwt }.to raise_error(JWT::EncodeError, 'Token is not signed')
      end

      it 'requires a base64url-encoded payload' do
        expect { nested_token.sign!(algorithm: 'HS256', key: outer_secret, header: { b64: false }) }.to raise_error(JWT::EncodeError)
      end

      it 'cannot be signed twice' do
        nested_token.sign!(algorithm: 'HS256', key: outer_secret)
        expect { nested_token.sign!(algorithm: 'HS256', key: outer_secret) }.to raise_error(JWT::EncodeError, 'Token already signed')
      end

      it 'can retry signing with a different algorithm after a key error' do
        expect { nested_token.sign!(algorithm: 'HS256', key: nil) }.to raise_error(JWT::EncodeError)
        nested_token.sign!(algorithm: 'HS384', key: outer_secret)
        expect(JWT::EncodedToken.new(nested_token.jwt).header.fetch('alg')).to eq('HS384')
      end

      it 'signs the final header even if the signing input was read earlier' do
        nested_token.signing_input
        nested_token.sign!(algorithm: 'HS256', key: outer_secret, header: { kid: 'outer' })
        expect(JWT::EncodedToken.new(nested_token.jwt).header).to eq('cty' => 'JWT', 'alg' => 'HS256', 'kid' => 'outer')
      end

      it 'creates a nested JWT with cty header set to JWT' do
        nested_token.sign!(algorithm: 'HS256', key: outer_secret)

        outer_token = JWT::EncodedToken.new(nested_token.jwt)
        expect(outer_token.header['cty']).to eq('JWT')
        expect(outer_token.header['alg']).to eq('HS256')
      end

      it 'preserves the inner JWT as the payload bytes' do
        nested_token.sign!(algorithm: 'HS256', key: outer_secret)

        encoded_payload = nested_token.jwt.split('.')[1]
        expect(JWT::Base64.url_decode(encoded_payload)).to eq(inner_jwt)
      end

      it 'allows traversal to the inner token after signing' do
        nested_token.sign!(algorithm: 'HS256', key: outer_secret)

        outer_token = JWT::EncodedNestedToken.new(nested_token.jwt)
        expect(outer_token.inner_token.to_s).to eq(inner_jwt)
      end

      it 'allows additional header fields' do
        nested_token.sign!(
          algorithm: 'HS256',
          key: outer_secret,
          header: { 'kid' => 'my-key-id' }
        )

        outer_token = JWT::EncodedToken.new(nested_token.jwt)
        expect(outer_token.header['kid']).to eq('my-key-id')
        expect(outer_token.header['cty']).to eq('JWT')
      end
    end

    context 'with RSA algorithm' do
      let(:rsa_private) { test_pkey('rsa-2048-private.pem') }
      let(:rsa_public) { rsa_private.public_key }
      let(:inner_jwt) { JWT.encode(inner_payload, inner_secret, 'HS256') }

      it 'creates a nested JWT signed with RSA' do
        nested_token.sign!(algorithm: 'RS256', key: rsa_private)

        outer_token = JWT::EncodedToken.new(nested_token.jwt)
        expect(outer_token.header['alg']).to eq('RS256')
        expect(outer_token.header['cty']).to eq('JWT')

        outer_token.verify_signature!(algorithm: 'RS256', key: rsa_public)
        expect(JWT::EncodedNestedToken.new(nested_token.jwt).inner_token.to_s).to eq(inner_jwt)
      end
    end
  end
end
