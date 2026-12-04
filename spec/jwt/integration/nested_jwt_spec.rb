# frozen_string_literal: true

RSpec.describe 'Nested JWT Integration' do
  def create_nested_jwt(inner_jwt, algorithm:, key:, header: nil)
    JWT::NestedToken.new(inner_jwt).tap do |nested|
      if header
        nested.sign!(algorithm: algorithm, key: key, header: header)
      else
        nested.sign!(algorithm: algorithm, key: key)
      end
    end.jwt
  end

  def signed_outer_layer(payload_segment, header = {})
    fields = { 'alg' => 'HS256', 'cty' => 'JWT' }.merge(header)
    input = [JWT::Base64.url_encode(JWT::JSON.generate(fields)), payload_segment].join('.')
    signature = JWT::JWA.create_signer(algorithm: 'HS256', key: 'outer').sign(data: input)
    JWT::EncodedNestedToken.new([input, JWT::Base64.url_encode(signature)].join('.'))
  end

  describe 'RFC 7519 Compliance' do
    describe 'Section 5.2 "cty" Header Parameter' do
      it 'MUST be present for Nested JWTs' do
        inner_jwt = JWT.encode({ sub: 'user' }, 'secret', 'HS256')
        nested_jwt = create_nested_jwt(inner_jwt, algorithm: 'HS256', key: 'outer')

        token = JWT::EncodedToken.new(nested_jwt)
        expect(token.header).to have_key('cty')
      end

      it 'value MUST be "JWT"' do
        inner_jwt = JWT.encode({ sub: 'user' }, 'secret', 'HS256')
        nested_jwt = create_nested_jwt(inner_jwt, algorithm: 'HS256', key: 'outer')

        token = JWT::EncodedToken.new(nested_jwt)
        expect(token.header['cty']).to eq('JWT')
      end
    end

    describe 'Section 7.2 Validating a JWT - Step 8' do
      it 'handles cty="JWT" by identifying as nested' do
        inner_jwt = JWT.encode({ sub: 'user' }, 'secret', 'HS256')
        nested_jwt = create_nested_jwt(inner_jwt, algorithm: 'HS256', key: 'outer')

        token = JWT::EncodedNestedToken.new(nested_jwt)
        expect(token.nested?).to be(true)
      end

      %w[jwt application/JWT].each do |cty|
        it "verifies a compact nested token with cty=#{cty}" do
          inner = JWT.encode({ sub: 'user' }, 'secret', 'HS256')
          encoded = signed_outer_layer(JWT::Base64.url_encode(inner), 'cty' => cty)
          keys = [{ algorithm: 'HS256', key: 'outer' }, { algorithm: 'HS256', key: 'secret' }]
          expect(encoded.verify!(keys: keys).last.payload.fetch('sub')).to eq('user')
        end
      end

      it 'does not identify non-nested tokens as nested' do
        simple_jwt = JWT.encode({ sub: 'user' }, 'secret', 'HS256')

        token = JWT::EncodedNestedToken.new(simple_jwt)
        expect(token.nested?).to be(false)
      end

      it 'does not identify a token as nested when cty is not valid UTF-8' do
        header = JWT::Base64.url_encode(%({"alg":"HS256","cty":"\xFF"}).b)
        token = JWT::EncodedNestedToken.new([header, JWT::Base64.url_encode('{}'), 'sig'].join('.'))

        expect(token.nested?).to be(false)
        expect(token.inner_token).to be_nil
        expect(token.unwrap_all.size).to eq(1)
      end
    end
  end

  describe 'JWT::NestedToken instance API' do
    it 'creates a nested token with cty header' do
      inner = JWT.encode({ sub: 'user' }, 'secret', 'HS256')

      nested = JWT::NestedToken.new(inner)
      nested.sign!(algorithm: 'HS256', key: 'outer_secret')

      outer = JWT::EncodedNestedToken.new(nested.jwt)
      expect(outer.nested?).to be(true)
      expect(outer.inner_token.to_s).to eq(inner)
    end

    it 'allows additional headers' do
      inner = JWT.encode({ sub: 'user' }, 'secret', 'HS256')

      nested = JWT::NestedToken.new(inner)
      nested.sign!(algorithm: 'HS256', key: 'outer_secret', header: { 'kid' => 'key-1' })

      outer = JWT::EncodedToken.new(nested.jwt)
      expect(outer.header['cty']).to eq('JWT')
      expect(outer.header['kid']).to eq('key-1')
    end
  end

  describe 'JWT::EncodedNestedToken' do
    let(:inner_payload) { { 'user_id' => 123 } }
    let(:inner_jwt) { JWT.encode(inner_payload, 'inner_secret', 'HS256') }
    let(:nested_jwt) { create_nested_jwt(inner_jwt, algorithm: 'HS256', key: 'outer_secret') }

    describe '#nested?' do
      it 'returns true for nested JWTs' do
        token = JWT::EncodedNestedToken.new(nested_jwt)
        expect(token.nested?).to be(true)
      end

      it 'returns false for simple JWTs' do
        token = JWT::EncodedNestedToken.new(inner_jwt)
        expect(token.nested?).to be(false)
      end
    end

    describe '#inner_token' do
      it 'returns the inner token for nested JWTs' do
        outer = JWT::EncodedNestedToken.new(nested_jwt)
        inner = outer.inner_token

        expect(inner).to be_a(JWT::EncodedToken)
        expect(inner.header['alg']).to eq('HS256')
        expect(inner.unverified_payload).to eq(inner_payload)
      end

      it 'returns nil for non-nested JWTs' do
        token = JWT::EncodedNestedToken.new(inner_jwt)
        expect(token.inner_token).to be_nil
      end
    end

    describe '#unwrap_all' do
      it 'returns all tokens for a two-level nested JWT' do
        outer = JWT::EncodedNestedToken.new(nested_jwt)
        tokens = outer.unwrap_all(max_depth: 10)

        expect(tokens.length).to eq(2)
        expect(tokens.first.jwt).to eq(nested_jwt)
        expect(tokens.last.unverified_payload).to eq(inner_payload)
      end

      it 'returns all tokens for a deeply nested JWT' do
        level1 = JWT.encode(inner_payload, 's1', 'HS256')
        level2 = create_nested_jwt(level1, algorithm: 'HS256', key: 's2')
        level3 = create_nested_jwt(level2, algorithm: 'HS256', key: 's3')

        outer = JWT::EncodedNestedToken.new(level3)
        tokens = outer.unwrap_all(max_depth: 10)

        expect(tokens.length).to eq(3)
        expect(tokens.last.unverified_payload).to eq(inner_payload)
      end

      it 'rejects nesting that exceeds max depth' do
        level1 = JWT.encode(inner_payload, 's1', 'HS256')
        level2 = create_nested_jwt(level1, algorithm: 'HS256', key: 's2')
        level3 = create_nested_jwt(level2, algorithm: 'HS256', key: 's3')

        outer = JWT::EncodedNestedToken.new(level3)
        expect { outer.unwrap_all(max_depth: 2) }.to raise_error(JWT::MalformedTokenError, 'Nested JWT exceeds maximum depth of 2')
      end

      it 'returns single-element array for non-nested JWT' do
        token = JWT::EncodedNestedToken.new(inner_jwt)
        tokens = token.unwrap_all(max_depth: 10)

        expect(tokens.length).to eq(1)
        expect(tokens.first.jwt).to eq(inner_jwt)
      end
    end
  end

  describe 'error handling' do
    let(:keys) { [{ algorithm: 'HS256', key: 'outer' }, { algorithm: 'HS256', key: 'secret' }] }

    it 'rejects an empty payload when reading the inner token' do
      outer = signed_outer_layer('')
      expect { outer.inner_token }.to raise_error(JWT::MalformedTokenError, 'Encoded payload is empty')
    end

    it 'rejects a payload segment that is not base64url' do
      outer = signed_outer_layer('%')
      expect { outer.verify!(keys: keys) }.to raise_error(JWT::Base64DecodeError)
    end

    it 'rejects a decoded payload that is not a compact JWT' do
      jwt = create_nested_jwt(JWT::Base64.url_encode('plain text'), algorithm: 'HS256', key: 'outer')
      outer = JWT::EncodedNestedToken.new(jwt)
      expect { outer.verify!(keys: keys) }.to raise_error(JWT::MalformedTokenError, 'Invalid segment encoding')
    end

    it 'rejects an unencoded payload when reading the inner token' do
      outer = signed_outer_layer('hello', 'b64' => false, 'crit' => ['b64'])
      expect { outer.inner_token }.to raise_error(JWT::MalformedTokenError, 'Nested JWT payload must be base64url-encoded')
    end

    [0, 1.5].each do |depth|
      it "rejects max_depth #{depth.inspect} during both inspection and verification" do
        jwt = JWT.encode({ sub: 'user' }, 'outer', 'HS256')
        outer = JWT::EncodedNestedToken.new(jwt)
        expect { outer.unwrap_all(max_depth: depth) }.to raise_error(ArgumentError, /max_depth/)
        expect { outer.verify!(keys: keys.take(1), max_depth: depth) }.to raise_error(ArgumentError, /max_depth/)
      end
    end

    it 'raises VerificationError for invalid inner signature during verify!' do
      inner_jwt = JWT.encode({ sub: 'user' }, 'secret', 'HS256')
      nested_jwt = create_nested_jwt(inner_jwt, algorithm: 'HS256', key: 'outer')

      expect do
        JWT::EncodedNestedToken.new(nested_jwt).verify!(
          keys: [
            { algorithm: 'HS256', key: 'outer' },
            { algorithm: 'HS256', key: 'wrong_secret' }
          ]
        )
      end.to raise_error(JWT::VerificationError)
    end

    it 'raises VerificationError for invalid outer signature during verify!' do
      inner_jwt = JWT.encode({ sub: 'user' }, 'secret', 'HS256')
      nested_jwt = create_nested_jwt(inner_jwt, algorithm: 'HS256', key: 'outer')

      expect do
        JWT::EncodedNestedToken.new(nested_jwt).verify!(
          keys: [
            { algorithm: 'HS256', key: 'wrong_outer' },
            { algorithm: 'HS256', key: 'secret' }
          ]
        )
      end.to raise_error(JWT::VerificationError)
    end
  end

  describe 'end-to-end usage example' do
    it 'demonstrates complete nested JWT workflow' do
      inner_payload = { 'user_id' => 123, 'role' => 'admin' }
      inner_key = 'inner_secret'
      inner_jwt = JWT.encode(inner_payload, inner_key, 'HS256')

      outer_key = test_pkey('rsa-2048-private.pem')
      nested = JWT::NestedToken.new(inner_jwt)
      nested.sign!(
        algorithm: 'RS256',
        key: outer_key
      )

      tokens = JWT::EncodedNestedToken.new(nested.jwt).verify!(
        keys: [
          { algorithm: 'RS256', key: outer_key.public_key },
          { algorithm: 'HS256', key: inner_key }
        ]
      )

      expect(tokens.last.payload).to eq({ 'user_id' => 123, 'role' => 'admin' })
    end
  end
end
