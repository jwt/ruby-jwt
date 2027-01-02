# frozen_string_literal: true

RSpec.describe JWT::Token do
  let(:payload) { { 'pay' => 'load' } }
  let(:header) { {} }

  subject(:token) { described_class.new(payload: payload, header: header) }

  describe '#sign!' do
    it 'signs the token' do
      token.sign!(algorithm: 'HS256', key: 'secret')

      expect(JWT::EncodedToken.new(token.jwt).valid_signature?(algorithm: 'HS256', key: 'secret')).to be(true)
    end

    it 'produces a mutable US-ASCII token and signing input' do
      token.sign!(algorithm: 'HS256', key: 'secret')

      strings = [token.jwt, token.signing_input, JWT::EncodedToken.new(token.jwt).signing_input]
      expect(strings.map { |string| [string.frozen?, string.encoding] }).to all(eq([false, Encoding::US_ASCII]))
    end

    context 'when signed twice' do
      before do
        token.sign!(algorithm: 'HS256', key: 'secret')
      end

      it 'raises' do
        expect { token.sign!(algorithm: 'HS256', key: 'secret') }.to raise_error(JWT::EncodeError)
      end
    end

    context 'when RSA JWK is given as key' do
      let(:jwk) { JWT::JWK::RSA.new(OpenSSL::PKey::RSA.new(2048), alg: 'RS256') }

      it 'signs the token' do
        token.sign!(key: jwk, algorithm: []) # any algorithm is fine here

        expect(JWT::EncodedToken.new(token.jwt).valid_signature?(algorithm: 'RS256', key: jwk.verify_key)).to be(true)
      end

      context 'with algorithm provided in sign call' do
        it 'signs the token' do
          token.sign!(algorithm: %w[RS256 RS512], key: jwk)

          expect(JWT::EncodedToken.new(token.jwt).valid_signature?(algorithm: 'RS256', key: jwk.verify_key)).to be(true)
        end
      end

      context 'with mismatching algorithm provided in sign call' do
        it 'signs the token' do
          expect { token.sign!(algorithm: %w[RS384 RS512], key: jwk) }.to raise_error(JWT::EncodeError, 'Provided JWKs do not support one of the specified algorithms: RS384, RS512')
        end
      end

      context 'with algorithm provided as a Symbol in sign call' do
        it 'signs the token' do
          token.sign!(algorithm: :RS256, key: jwk)

          expect(JWT::EncodedToken.new(token.jwt).valid_signature?(algorithm: 'RS256', key: jwk.verify_key)).to be(true)
        end
      end

      context 'with algorithm provided as a JWA object in sign call' do
        it 'signs the token' do
          token.sign!(algorithm: JWT::JWA.resolve('RS256'), key: jwk)

          expect(JWT::EncodedToken.new(token.jwt).valid_signature?(algorithm: 'RS256', key: jwk.verify_key)).to be(true)
        end
      end
    end

    context 'when string key is given but not algorithm' do
      it 'raises an error' do
        expect { token.sign!(key: 'secret') }.to raise_error(ArgumentError, /missing keyword/)
      end
    end

    context 'when the signing input was read before signing' do
      it 'signs the header with the alg header' do
        token.signing_input
        token.sign!(algorithm: 'HS256', key: 'secret')

        expect(JWT::EncodedToken.new(token.jwt).header).to eq('alg' => 'HS256')
        expect(JWT.decode(token.jwt, 'secret', true, algorithm: 'HS256')).to eq([payload, { 'alg' => 'HS256' }])
      end
    end

    context 'when the payload changes after the signing input was read' do
      it 'signs the current payload' do
        token.signing_input
        payload['pay'] = 'changed'
        token.sign!(algorithm: 'HS256', key: 'secret')

        expect(JWT.decode(token.jwt, 'secret', true, algorithm: 'HS256')).to eq([{ 'pay' => 'changed' }, { 'alg' => 'HS256' }])
      end
    end

    context 'when the encoded header was read before signing' do
      let(:header) { { 'kid' => 'my-key' } }

      it 'signs the header with the alg header' do
        token.encoded_header
        token.sign!(algorithm: 'HS256', key: 'secret')

        expect(JWT::EncodedToken.new(token.jwt).header).to eq('kid' => 'my-key', 'alg' => 'HS256')
      end
    end

    context 'when the header is nil' do
      let(:header) { nil }

      it 'signs the token with the alg header' do
        token.sign!(algorithm: 'HS256', key: 'secret')

        expect(JWT.decode(token.jwt, 'secret', true, algorithm: 'HS256')).to eq([payload, { 'alg' => 'HS256' }])
      end
    end

    context 'when signing failed before' do
      before do
        expect { token.sign!(algorithm: 'HS256', key: nil) }.to raise_error(JWT::EncodeError, 'HMAC key expected to be a String')
      end

      it 'leaves the header as it was' do
        expect(token.header).to eq({})
      end

      it 'can be signed with another algorithm' do
        token.sign!(algorithm: 'HS384', key: 'secret')

        expect(JWT::EncodedToken.new(token.jwt).header).to eq('alg' => 'HS384')
        expect(JWT.decode(token.jwt, 'secret', true, algorithm: 'HS384')).to eq([payload, { 'alg' => 'HS384' }])
      end
    end
  end

  context 'when EC JWK is given as key' do
    let(:jwk) { JWT::JWK::EC.new(test_pkey('ec384-private.pem')) }

    it 'signs the token' do
      token.sign!(key: jwk, algorithm: [])

      expect(JWT::EncodedToken.new(token.jwt).valid_signature?(algorithm: [], key: jwk)).to be(true)
    end
  end

  describe '#jwt' do
    context 'when token is signed' do
      before do
        token.sign!(algorithm: 'HS256', key: 'secret')
      end

      it 'returns a signed and encoded token' do
        expect(token.jwt).to eq('eyJhbGciOiJIUzI1NiJ9.eyJwYXkiOiJsb2FkIn0.UEhDY1Qlj29ammxuVRA_-gBah4qTy5FngIWg0yEAlC0')
        expect(JWT.decode(token.jwt, 'secret', true, algorithm: 'HS256')).to eq([{ 'pay' => 'load' }, { 'alg' => 'HS256' }])
      end
    end

    context 'when token is not signed' do
      it 'returns a signed and encoded token' do
        expect { token.jwt }.to raise_error(JWT::EncodeError)
      end
    end

    context 'when alg is given in header' do
      let(:header) { { 'alg' => 'HS123' } }

      before do
        token.sign!(algorithm: 'HS256', key: 'secret')
      end

      it 'returns a signed and encoded token' do
        expect(JWT::EncodedToken.new(token.jwt).header).to eq({ 'alg' => 'HS123' })
      end
    end
  end

  describe '#signature' do
    context 'when token is not signed' do
      it 'raises' do
        expect { token.signature }.to raise_error(JWT::EncodeError, 'Token is not signed')
      end
    end
  end

  describe '#encoded_signature' do
    context 'when token is not signed' do
      it 'raises' do
        expect { token.encoded_signature }.to raise_error(JWT::EncodeError, 'Token is not signed')
      end
    end
  end

  describe '#detach_payload!' do
    context 'before token is signed' do
      it 'detaches the payload' do
        token.detach_payload!
        token.sign!(algorithm: 'HS256', key: 'secret')
        expect(token.jwt).to eq('eyJhbGciOiJIUzI1NiJ9..UEhDY1Qlj29ammxuVRA_-gBah4qTy5FngIWg0yEAlC0')
      end
    end

    context 'after the token has been rendered' do
      before do
        token.sign!(algorithm: 'HS256', key: 'secret')
        token.jwt
      end

      it 'detaches the payload' do
        token.detach_payload!
        expect(token.jwt).to eq('eyJhbGciOiJIUzI1NiJ9..UEhDY1Qlj29ammxuVRA_-gBah4qTy5FngIWg0yEAlC0')
      end

      it 'detaches the payload from #to_s' do
        token.detach_payload!
        expect(token.to_s).to eq('eyJhbGciOiJIUzI1NiJ9..UEhDY1Qlj29ammxuVRA_-gBah4qTy5FngIWg0yEAlC0')
      end

      it 'keeps the encoded payload available' do
        token.detach_payload!
        expect(token.encoded_payload).to eq('eyJwYXkiOiJsb2FkIn0')
      end
    end
  end

  describe '#verify_claims!' do
    context 'when required_claims is passed' do
      it 'raises error' do
        expect { token.verify_claims!(required: ['exp']) }.to raise_error(JWT::MissingRequiredClaim, 'Missing required claim exp')
      end
    end
  end

  describe '#valid_claims?' do
    context 'exp claim' do
      let(:payload) { { 'exp' => Time.now.to_i - 10, 'pay' => 'load' } }

      context 'when claim is valid' do
        it 'returns true' do
          expect(token.valid_claims?(exp: { leeway: 1000 })).to be(true)
        end
      end

      context 'when claim is invalid' do
        it 'returns true' do
          expect(token.valid_claims?(:exp)).to be(false)
        end
      end
    end
  end

  describe '#claim_errors' do
    context 'exp claim' do
      let(:payload) { { 'exp' => Time.now.to_i - 10, 'pay' => 'load' } }

      context 'when claim is valid' do
        it 'returns empty array' do
          expect(token.claim_errors(exp: { leeway: 1000 })).to be_empty
        end
      end

      context 'when claim is invalid' do
        it 'returns array with error objects' do
          expect(token.claim_errors(:exp).map(&:message)).to eq(['Signature has expired'])
        end
      end
    end
  end
end
