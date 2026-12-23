# frozen_string_literal: true

RSpec.describe JWT::EncodedNestedToken do
  let(:inner_secret) { 'inner_secret_key' }
  let(:outer_secret) { 'outer_secret_key' }
  let(:inner_payload) { { 'user_id' => 123, 'role' => 'admin' } }

  describe '#verify!' do
    let(:inner_jwt) { JWT.encode(inner_payload, inner_secret, 'HS256') }
    let(:nested_jwt) do
      JWT::NestedToken.new(inner_jwt).tap do |token|
        token.sign!(algorithm: 'HS256', key: outer_secret)
      end.jwt
    end

    it 'decodes a nested JWT and returns all levels' do
      tokens = described_class.new(nested_jwt).verify!(
        keys: [
          { algorithm: 'HS256', key: outer_secret },
          { algorithm: 'HS256', key: inner_secret }
        ]
      )

      expect(tokens.length).to eq(2)
      expect(tokens.first.header['cty']).to eq('JWT')
      expect(tokens.last.payload).to eq(inner_payload)
    end

    it 'supports multiple nesting levels' do
      level_1_jwt = JWT.encode(inner_payload, 'secret_1', 'HS256')
      level2 = JWT::NestedToken.new(level_1_jwt)
      level2.sign!(algorithm: 'HS384', key: 'secret_2')
      level3 = JWT::NestedToken.new(level2.jwt)
      level3.sign!(algorithm: 'HS512', key: 'secret_3')

      tokens = described_class.new(level3.jwt).verify!(
        keys: [
          { algorithm: 'HS512', key: 'secret_3' },
          { algorithm: 'HS384', key: 'secret_2' },
          { algorithm: 'HS256', key: 'secret_1' }
        ]
      )

      expect(tokens.length).to eq(3)
      expect(tokens[0].header['alg']).to eq('HS512')
      expect(tokens[1].header['alg']).to eq('HS384')
      expect(tokens[2].header['alg']).to eq('HS256')
      expect(tokens.last.payload).to eq(inner_payload)
    end

    let(:keys) { [{ algorithm: 'HS256', key: outer_secret }, { algorithm: 'HS256', key: inner_secret }] }

    context 'with an expired inner token' do
      let(:inner_payload) { { 'exp' => 1 } }

      [nil, [:exp], { exp: { leeway: 1 } }].each do |claims|
        it "checks expiration with claims set to #{claims.inspect}" do
          expect { described_class.new(nested_jwt).verify!(keys: keys, claims: claims) }.to raise_error(JWT::ExpiredSignature)
        end
      end
    end

    context 'with an unknown extension in the crit header of the outer layer' do
      let(:nested_jwt) do
        JWT::NestedToken.new(inner_jwt).tap do |token|
          token.sign!(algorithm: 'HS256', key: outer_secret, header: { 'crit' => ['urn:example:ext'], 'urn:example:ext' => true })
        end.jwt
      end

      [
        { known_crit: [] },
        [:exp, { known_crit: [] }],
        [:known_crit],
        [{ known_crit: ['urn:example:ext'] }, { known_crit: [] }],
        [{ known_crit: ['urn:example:ext'] }, :known_crit]
      ].each do |claims|
        it "rejects the token with claims set to #{claims.inspect}" do
          expect do
            described_class.new(nested_jwt).verify!(keys: keys, claims: claims)
          end.to raise_error(JWT::InvalidCritError, 'Crit header contains unknown extensions: urn:example:ext')
        end
      end

      it 'accepts the token when known_crit lists the extension' do
        tokens = described_class.new(nested_jwt).verify!(keys: keys, claims: { known_crit: ['urn:example:ext'] })
        expect(tokens.last.payload).to eq(inner_payload)
      end

      it 'does not check the crit header when known_crit is not given' do
        expect(described_class.new(nested_jwt).verify!(keys: keys).last.payload).to eq(inner_payload)
      end

      it 'leaves the innermost token unverified when the outer layer fails the check' do
        nested = described_class.new(nested_jwt)
        tokens = nested.verify!(keys: keys)

        expect { nested.verify_claims!(claims: { known_crit: [] }) }.to raise_error(JWT::InvalidCritError)
        expect { tokens.last.payload }.to raise_error(JWT::TokenError, 'Verify the token claims before accessing the payload')
      end
    end

    it 'stops at an invalid signature before reading the inner token' do
      nested = described_class.new(nested_jwt)
      expect(nested).not_to receive(:decode_inner)
      expect { nested.verify!(keys: [{ algorithm: 'HS256', key: 'wrong' }]) }.to raise_error(JWT::VerificationError)
    end

    it 'enforces the maximum depth through verify!' do
      expect { described_class.new(nested_jwt).verify!(keys: keys, max_depth: 1) }.to raise_error(JWT::MalformedTokenError, /maximum depth of 1/)
    end

    it 'requires a key configuration for each nested layer' do
      expect { described_class.new(nested_jwt).verify!(keys: keys.take(1)) }.to raise_error(JWT::MalformedTokenError, /layer count/)
    end

    it 'rejects unknown per-layer options' do
      keys.first[:claims] = [:exp]
      expect { described_class.new(nested_jwt).verify!(keys: keys) }.to raise_error(ArgumentError, /unknown keyword/)
    end

    it 'requires an array of key configurations' do
      expect { described_class.new(nested_jwt).verify!(keys: keys.first) }.to raise_error(ArgumentError, /Array/)
    end

    it 'requires each key configuration to be a hash' do
      expect { described_class.new(nested_jwt).verify!(keys: [nil]) }.to raise_error(ArgumentError, /Hash/)
    end

    it 'supports key lookup at an individual layer' do
      keys[0] = { algorithm: 'HS256', key_finder: ->(_token) { outer_secret } }
      expect(described_class.new(nested_jwt).verify!(keys: keys).last.payload).to eq(inner_payload)
    end

    it 'requires a signing algorithm in every layer configuration' do
      keys.last[:algorithm] = 'none'
      expect { described_class.new(nested_jwt).verify!(keys: keys) }.to raise_error(JWT::IncorrectAlgorithm)
    end

    it 'rejects empty key configurations' do
      expect { described_class.new(nested_jwt).verify!(keys: []) }.to raise_error(JWT::MalformedTokenError, /layer count/)
    end

    context 'with an unsigned inner token' do
      let(:inner_jwt) { JWT.encode(inner_payload, nil, 'none') }

      it 'requires a signature on every layer' do
        expect { described_class.new(nested_jwt).verify!(keys: keys) }.to raise_error(JWT::VerificationError)
      end
    end

    it 'raises an error if outer signature verification fails' do
      expect do
        described_class.new(nested_jwt).verify!(
          keys: [
            { algorithm: 'HS256', key: 'wrong_key' },
            { algorithm: 'HS256', key: inner_secret }
          ]
        )
      end.to raise_error(JWT::VerificationError, 'Signature verification failed')
    end

    it 'requires every signature to pass before claims can be verified' do
      nested = described_class.new(nested_jwt)
      expect do
        nested.verify_signatures!(
          keys: [
            { algorithm: 'HS256', key: outer_secret },
            { algorithm: 'HS256', key: 'wrong_key' }
          ]
        )
      end.to raise_error(JWT::VerificationError, 'Signature verification failed')
      expect { nested.verify_claims! }.to raise_error(JWT::TokenError, /Verify nested token signatures/)
    end

    it 'rejects a missing outer layer even when the remaining signature verifies' do
      simple_jwt = JWT.encode(inner_payload, inner_secret, 'HS256')

      expect do
        described_class.new(simple_jwt).verify!(
          keys: [
            { algorithm: 'HS256', key: inner_secret },
            { algorithm: 'HS256', key: 'extra_key' }
          ]
        )
      end.to raise_error(JWT::MalformedTokenError, /layer count/)
    end

    context 'with different algorithms at each level' do
      let(:rsa_private) { test_pkey('rsa-2048-private.pem') }
      let(:rsa_public) { rsa_private.public_key }

      it 'supports HS256 inner with RS256 outer' do
        inner_jwt = JWT.encode(inner_payload, inner_secret, 'HS256')
        nested = JWT::NestedToken.new(inner_jwt)
        nested.sign!(algorithm: 'RS256', key: rsa_private)

        tokens = described_class.new(nested.jwt).verify!(
          keys: [
            { algorithm: 'RS256', key: rsa_public },
            { algorithm: 'HS256', key: inner_secret }
          ]
        )

        expect(tokens.length).to eq(2)
        expect(tokens.first.header['alg']).to eq('RS256')
        expect(tokens.last.header['alg']).to eq('HS256')
        expect(tokens.last.payload).to eq(inner_payload)
      end

      it 'supports RS256 inner with HS256 outer' do
        inner_jwt = JWT.encode(inner_payload, rsa_private, 'RS256')
        nested = JWT::NestedToken.new(inner_jwt)
        nested.sign!(algorithm: 'HS256', key: outer_secret)

        tokens = described_class.new(nested.jwt).verify!(
          keys: [
            { algorithm: 'HS256', key: outer_secret },
            { algorithm: 'RS256', key: rsa_public }
          ]
        )

        expect(tokens.length).to eq(2)
        expect(tokens.first.header['alg']).to eq('HS256')
        expect(tokens.last.header['alg']).to eq('RS256')
        expect(tokens.last.payload).to eq(inner_payload)
      end
    end
  end
end
