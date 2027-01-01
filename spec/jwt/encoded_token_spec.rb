# frozen_string_literal: true

RSpec.describe JWT::EncodedToken do
  let(:payload) { { 'pay' => 'load' } }
  let(:header) { {} }
  let(:encoded_token) { JWT::Token.new(payload: payload, header: header).tap { |t| t.sign!(algorithm: 'HS256', key: 'secret') }.jwt }
  let(:detached_payload_token) do
    JWT::Token.new(payload: payload).tap do |t|
      t.detach_payload!
      t.sign!(algorithm: 'HS256', key: 'secret')
    end
  end

  subject(:token) { described_class.new(encoded_token) }

  describe '#unverified_payload' do
    it { expect(token.unverified_payload).to eq(payload) }

    context 'when payload is detached' do
      let(:encoded_token) { detached_payload_token.jwt }

      context 'when payload provided in separate' do
        before { token.encoded_payload = detached_payload_token.encoded_payload }
        it { expect(token.unverified_payload).to eq(payload) }
      end

      context 'when payload is not provided' do
        it 'raises decode error' do
          expect { token.unverified_payload }.to raise_error(JWT::MalformedTokenError, 'Encoded payload is empty')
        end
      end

      context 'when the signature is also empty' do
        let(:encoded_token) do
          JWT::Token.new(payload: payload).tap do |t|
            t.detach_payload!
            t.sign!(algorithm: 'none', key: nil)
          end.jwt
        end

        it 'keeps the empty payload and signature segments' do
          expect(token.encoded_payload).to eq('')
          expect(token.encoded_signature).to eq('')
        end

        it 'raises decode error' do
          expect { token.unverified_payload }.to raise_error(JWT::MalformedTokenError, 'Encoded payload is empty')
        end
      end
    end

    context 'when payload is not encoded and the b64 crit is enabled' do
      subject(:token) { described_class.new(encoded_token) }
      let(:encoded_token) { 'eyJhbGciOiJIUzI1NiIsImI2NCI6ZmFsc2UsImNyaXQiOlsiYjY0Il19..signature' }
      before { token.encoded_payload = '{"foo": "bar"}' }

      it 'handles the payload encoding' do
        expect(token.unverified_payload).to eq({ 'foo' => 'bar' })
      end

      context 'when encoded_payload is cleared to nil' do
        before { token.encoded_payload = nil }

        it 'raises JWT::MalformedTokenError' do
          expect { token.unverified_payload }.to raise_error(JWT::MalformedTokenError, 'Encoded payload is empty')
        end
      end
    end

    context 'when payload is not encoded and missing or empty' do
      let(:unencoded_header) { JWT::Base64.url_encode(JWT::JSON.generate('alg' => 'none', 'b64' => false, 'crit' => ['b64'])) }

      ['..', '.', ''].each do |suffix|
        context "with suffix #{suffix.inspect}" do
          let(:encoded_token) { "#{unencoded_header}#{suffix}" }

          it 'raises JWT::MalformedTokenError from #unverified_payload' do
            expect { token.unverified_payload }.to raise_error(JWT::MalformedTokenError, 'Encoded payload is empty')
          end

          it 'raises JWT::MalformedTokenError from #verify_claims!' do
            expect { token.verify_claims! }.to raise_error(JWT::MalformedTokenError, 'Encoded payload is empty')
          end

          it 'returns false from #valid_claims? and reports the error in #claim_errors' do
            expect(token.valid_claims?).to be(false)
            expect(token.claim_errors.map(&:message)).to eq(['Encoded payload is empty'])
          end
        end
      end

      it 'returns false from #valid? for a three-segment none token with an empty payload' do
        token = described_class.new("#{unencoded_header}..")

        expect(token.valid?(signature: { algorithm: 'none', key: '' })).to be(false)
      end
    end

    context 'when token is the empty string' do
      let(:encoded_token) { '' }

      it 'raises decode error' do
        expect { token.unverified_payload }.to raise_error(JWT::MalformedTokenError, 'Invalid segment encoding')
      end
    end
  end

  describe '#payload' do
    context 'when token is verified using #valid?' do
      before do
        token.valid?(signature: { algorithm: 'HS256', key: 'secret' })
      end

      it { expect(token.payload).to eq(payload) }
    end

    context 'when token is verified using #verify_signature! and #verify_claims!' do
      before do
        token.verify_signature!(algorithm: 'HS256', key: 'secret')
        token.verify_claims!
      end

      it { expect(token.payload).to eq(payload) }
    end

    context 'when token is checked using #valid_signature? and #valid_claims?' do
      before do
        token.valid_signature?(algorithm: 'HS256', key: 'secret')
        token.valid_claims?
      end

      it { expect(token.payload).to eq(payload) }
    end

    context 'when token is verified using #verify_signature!' do
      before { token.verify_signature!(algorithm: 'HS256', key: 'secret') }

      it 'raises an error' do
        expect { token.payload }.to raise_error(JWT::TokenError, 'Verify the token claims before accessing the payload')
      end
    end

    context 'when the payload is not encoded' do
      let(:unencoded_header) { { 'alg' => 'HS256', 'b64' => false, 'crit' => ['b64'] } }
      let(:encoded_token) do
        signing_input = "#{JWT::Base64.url_encode(JWT::JSON.generate(unencoded_header))}.#{JWT::JSON.generate(payload)}"
        "#{signing_input}.#{JWT::Base64.url_encode(OpenSSL::HMAC.digest('SHA256', 'secret', signing_input))}"
      end

      before { token.verify_signature!(algorithm: 'HS256', key: 'secret') }

      context 'when only the signature is verified' do
        let(:payload) { { 'exp' => Time.now.to_i - 60 } }

        it 'raises an error after the unverified payload is read' do
          expect(token.unverified_payload).to eq(payload)
          expect { token.payload }.to raise_error(JWT::TokenError, 'Verify the token claims before accessing the payload')
        end

        it 'still verifies the claims' do
          token.unverified_payload
          expect { token.verify_claims! }.to raise_error(JWT::ExpiredSignature)
          expect { token.payload }.to raise_error(JWT::TokenError, 'Verify the token claims before accessing the payload')
        end
      end

      context 'when the signature and the claims are verified' do
        let(:payload) { { 'exp' => Time.now.to_i + 60 } }

        it 'returns the payload' do
          token.verify_claims!
          expect(token.payload).to eq(payload)
        end
      end

      context 'when the b64 crit header is missing' do
        let(:unencoded_header) { { 'alg' => 'HS256', 'b64' => false } }

        it 'raises JWT::InvalidCritError' do
          expect { token.unverified_payload }.to raise_error(JWT::InvalidCritError, 'Crit header missing')
        end
      end
    end

    context 'when token is verified using #valid_signature? but is not valid' do
      before { token.valid_signature?(algorithm: 'HS256', key: 'wrong') }

      it 'raises an error' do
        expect { token.payload }.to raise_error(JWT::TokenError, 'Verify the token signature before accessing the payload')
      end
    end

    context 'when a verified token is checked again with #valid_signature?' do
      before { token.verify!(signature: { algorithm: 'HS256', key: 'secret' }) }

      it 'stays verified when the arguments are invalid' do
        expect { token.valid_signature?(algorithm: 'HS256') }.to raise_error(ArgumentError)
        expect(token.payload).to eq(payload)
      end

      it 'is no longer verified when the key finder raises' do
        key_finder = ->(_token) { raise JWT::DecodeError, 'No key' }

        expect { token.valid_signature?(algorithm: 'HS256', key_finder: key_finder) }.to raise_error(JWT::DecodeError, 'No key')
        expect { token.payload }.to raise_error(JWT::TokenError, 'Verify the token signature before accessing the payload')
      end
    end

    context 'when token is not verified' do
      it 'raises an error' do
        expect { token.payload }.to raise_error(JWT::TokenError, 'Verify the token signature before accessing the payload')
      end
    end
  end

  describe '#encoded_payload=' do
    let(:other_payload) { { 'other' => 'payload' } }
    let(:other_encoded_payload) do
      JWT::Token.new(payload: other_payload).tap { |t| t.sign!(algorithm: 'HS256', key: 'secret') }.encoded_payload
    end

    context 'when token has been verified' do
      before { token.verify!(signature: { algorithm: 'HS256', key: 'secret' }) }

      it 'requires the token to be verified again' do
        token.encoded_payload = other_encoded_payload

        expect { token.payload }.to raise_error(JWT::DecodeError, 'Verify the token signature before accessing the payload')
      end

      it 'discards the previously decoded payload' do
        token.encoded_payload = other_encoded_payload

        expect(token.unverified_payload).to eq(other_payload)
      end

      it 'does not verify against the previous signing input' do
        token.encoded_payload = other_encoded_payload

        expect { token.verify!(signature: { algorithm: 'HS256', key: 'secret' }) }.to raise_error(JWT::VerificationError, 'Signature verification failed')
      end
    end

    context 'when the payload is reassigned to a matching payload' do
      let(:encoded_token) { detached_payload_token.jwt }

      before do
        token.encoded_payload = detached_payload_token.encoded_payload
        token.verify!(signature: { algorithm: 'HS256', key: 'secret' })
        token.encoded_payload = detached_payload_token.encoded_payload
      end

      it 'requires the claims to be verified again' do
        token.verify_signature!(algorithm: 'HS256', key: 'secret')

        expect { token.payload }.to raise_error(JWT::DecodeError, 'Verify the token claims before accessing the payload')
      end

      it 'can be verified again' do
        token.verify!(signature: { algorithm: 'HS256', key: 'secret' })

        expect(token.payload).to eq(payload)
      end
    end
  end

  describe '#header' do
    it { expect(token.header).to eq({ 'alg' => 'HS256' }) }

    context 'when token is the empty string' do
      let(:encoded_token) { '' }

      it 'raises decode error' do
        expect { token.header }.to raise_error(JWT::MalformedTokenError, 'Invalid segment encoding')
      end
    end

    ['[]', 'null', '"header"', '1', 'true', 'false'].each do |json|
      context "when the header is the JSON value #{json}" do
        let(:encoded_token) { "#{JWT::Base64.url_encode(json)}.#{JWT::Base64.url_encode('{}')}.signature" }

        it 'raises decode error' do
          expect { token.header }.to raise_error(JWT::MalformedTokenError, 'Token header not a JSON object')
        end

        it 'raises decode error when verifying the signature' do
          expect { token.verify_signature!(algorithm: 'HS256', key: 'secret') }.to raise_error(JWT::MalformedTokenError, 'Token header not a JSON object')
        end

        it 'raises decode error when reading the payload' do
          expect { token.unverified_payload }.to raise_error(JWT::MalformedTokenError, 'Token header not a JSON object')
        end
      end
    end
  end

  describe '#signature' do
    it { expect(token.signature).to be_a(String) }
  end

  describe '#signing_input' do
    it { expect(token.signing_input).to eq('eyJhbGciOiJIUzI1NiJ9.eyJwYXkiOiJsb2FkIn0') }
  end

  describe '#verify_signature!' do
    context 'when key is valid' do
      it 'does not raise' do
        expect(token.verify_signature!(algorithm: 'HS256', key: 'secret')).to eq(nil)
      end
    end

    context 'when key is invalid' do
      it 'raises an error' do
        expect { token.verify_signature!(algorithm: 'HS256', key: 'wrong') }.to raise_error(JWT::VerificationError, 'Signature verification failed')
      end
    end

    context 'when key is an array with one valid entry' do
      it 'does not raise' do
        expect(token.verify_signature!(algorithm: 'HS256', key: %w[wrong secret])).to eq(nil)
      end
    end

    context 'when algorithm is an empty array' do
      it 'raises an error' do
        expect { token.verify_signature!(key: 'secret', algorithm: []) }.to raise_error(JWT::VerificationError, 'No algorithm provided')
      end
    end

    context 'when algorithm is not given' do
      it 'raises an error' do
        expect { token.verify_signature!(key: 'secret') }.to raise_error(ArgumentError, /missing keyword/)
      end
    end

    context 'when header has invalid alg value' do
      let(:header) { { 'alg' => 'HS123' } }

      it 'does not raise' do
        expect(token.header).to eq(header)
        expect(token.verify_signature!(algorithm: 'HS256', key: 'secret')).to eq(nil)
      end
    end

    context 'when the token has an invalid UTF-8 byte sequence' do
      subject(:token) { described_class.new("#{encoded_token}\xFF".dup.force_encoding(Encoding::UTF_8)) }

      it 'raises decode error' do
        expect { token.verify_signature!(algorithm: 'HS256', key: 'secret') }.to raise_error(JWT::Base64DecodeError, 'Invalid base64 encoding')
      end
    end

    ['.extra', '.'].each do |suffix|
      context "when the token is followed by #{suffix.inspect}" do
        subject(:token) { described_class.new("#{encoded_token}#{suffix}") }

        it 'raises decode error' do
          expect { token.verify_signature!(algorithm: 'HS256', key: 'secret') }.to raise_error(JWT::MalformedTokenError, 'Too many segments')
        end

        it 'raises decode error from #valid_signature?' do
          expect { token.valid_signature?(algorithm: 'HS256', key: 'secret') }.to raise_error(JWT::MalformedTokenError, 'Too many segments')
        end

        it 'raises decode error from #valid? and #verify!' do
          signature = { algorithm: 'HS256', key: 'secret' }

          expect { token.valid?(signature: signature) }.to raise_error(JWT::MalformedTokenError, 'Too many segments')
          expect { token.verify!(signature: signature) }.to raise_error(JWT::MalformedTokenError, 'Too many segments')
        end

        it 'does not call the key finder' do
          key_finder = ->(_token) { raise 'key finder should not be called' }

          expect { token.verify_signature!(algorithm: 'HS256', key_finder: key_finder) }.to raise_error(JWT::MalformedTokenError, 'Too many segments')
        end

        it 'does not make the payload available' do
          token.verify_claims!

          expect { token.verify_signature!(algorithm: 'HS256', key: 'secret') }.to raise_error(JWT::MalformedTokenError)
          expect { token.payload }.to raise_error(JWT::TokenError, 'Verify the token signature before accessing the payload')
        end
      end
    end

    context 'when the token has no alg header and an unsupported algorithm is allowed' do
      let(:signing_input) { [{}, payload].map { |part| JWT::Base64.url_encode(JWT::JSON.generate(part)) }.join('.') }
      let(:signature) { JWT::JWA.resolve('HS256').sign(data: signing_input, signing_key: 'secret') }

      subject(:token) { described_class.new("#{signing_input}.#{JWT::Base64.url_encode(signature)}") }

      it 'tries the algorithms in the given order' do
        expect(token.valid_signature?(algorithm: %w[HS256 UNKNOWN], key: 'secret')).to be(true)
      end
    end

    context 'when the token has fewer than two segments' do
      subject(:token) { described_class.new(JWT::Base64.url_encode('{"alg":"none"}')) }

      it 'raises decode error' do
        expect { token.verify_signature!(algorithm: 'none', key: '') }.to raise_error(JWT::MalformedTokenError, 'Not enough segments')
        expect { token.valid_signature?(algorithm: 'none', key: '') }.to raise_error(JWT::MalformedTokenError, 'Not enough segments')
      end

      it 'does not call the key finder' do
        key_finder = ->(_token) { raise 'key finder should not be called' }

        expect { token.verify_signature!(algorithm: 'none', key_finder: key_finder) }.to raise_error(JWT::MalformedTokenError, 'Not enough segments')
      end
    end

    context 'when algorithm is none' do
      let(:none_token) { JWT.encode(payload, nil, 'none') }

      it 'accepts an unsigned token with an empty signature' do
        expect(described_class.new(none_token).verify_signature!(algorithm: 'none', key: '')).to eq(nil)
      end

      it 'rejects an unsigned token with a non-empty signature' do
        tampered = "#{none_token}#{JWT::Base64.url_encode('forged')}"

        expect { described_class.new(tampered).verify_signature!(algorithm: 'none', key: '') }.to raise_error(JWT::VerificationError, 'Signature verification failed')
      end

      it 'rejects an unsigned token with an invalid base64 signature' do
        tampered = "#{none_token}==="

        expect { described_class.new(tampered).verify_signature!(algorithm: 'none', key: '') }.to raise_error(JWT::Base64DecodeError, 'Invalid base64 encoding')
      end

      it 'rejects a token whose alg header is not none even when the signature is empty' do
        hs256_empty_sig = "#{token.encoded_header}.#{token.encoded_payload}."

        expect { described_class.new(hs256_empty_sig).verify_signature!(algorithm: 'none', key: '') }.to raise_error(JWT::VerificationError, 'Signature verification failed')
      end

      it 'rejects a token missing an alg header even when the signature is empty' do
        missing_alg = "#{JWT::Base64.url_encode('{}')}.#{token.encoded_payload}."

        expect { described_class.new(missing_alg).verify_signature!(algorithm: 'none', key: '') }.to raise_error(JWT::VerificationError, 'Signature verification failed')
      end

      it 'prints a deprecation warning when the alg header matches none with different case' do
        JWT.configuration.deprecation_warnings = :warn
        uppercase_none = "#{JWT::Base64.url_encode('{"alg":"NONE"}')}.#{JWT::Base64.url_encode('{"pay":"load"}')}."

        expect do
          expect(described_class.new(uppercase_none).valid_signature?(algorithm: 'none', key: '')).to be(true)
        end.to output(/\[DEPRECATION WARNING\] The alg header NONE only matches none when the case is ignored/).to_stderr
      end
    end

    context 'when algorithm includes none alongside another algorithm' do
      let(:forged_hs256) { "#{token.encoded_header}.#{token.encoded_payload}.#{JWT::Base64.url_encode('forged')}" }
      let(:empty_sig_hs256) { "#{token.encoded_header}.#{token.encoded_payload}." }
      let(:none_token) { JWT.encode(payload, nil, 'none') }

      it 'rejects a forged HS256 token with a direct key' do
        expect { described_class.new(forged_hs256).verify_signature!(algorithm: %w[HS256 none], key: 'secret') }.to raise_error(JWT::VerificationError, 'Signature verification failed')
      end

      it 'rejects an HS256 token with an empty signature with a direct key' do
        expect { described_class.new(empty_sig_hs256).verify_signature!(algorithm: %w[HS256 none], key: 'secret') }.to raise_error(JWT::VerificationError, 'Signature verification failed')
      end

      it 'rejects a forged HS256 token with a key_finder' do
        key_finder = ->(_token) { 'secret' }

        expect { described_class.new(forged_hs256).verify_signature!(algorithm: %w[HS256 none], key_finder: key_finder) }.to raise_error(JWT::VerificationError, 'Signature verification failed')
      end

      it 'rejects an HS256 token with an empty signature with a key_finder' do
        key_finder = ->(_token) { 'secret' }

        expect { described_class.new(empty_sig_hs256).verify_signature!(algorithm: %w[HS256 none], key_finder: key_finder) }.to raise_error(JWT::VerificationError, 'Signature verification failed')
      end

      it 'rejects a none token with a non-empty signature' do
        tampered = "#{none_token}#{JWT::Base64.url_encode('forged')}"

        expect { described_class.new(tampered).verify_signature!(algorithm: %w[HS256 none], key: 'secret') }.to raise_error(JWT::VerificationError, 'Signature verification failed')
      end

      it 'accepts a valid HS256 token' do
        expect(token.verify_signature!(algorithm: %w[HS256 none], key: 'secret')).to eq(nil)
      end

      it 'accepts a valid none token with an empty signature' do
        expect(described_class.new(none_token).verify_signature!(algorithm: %w[HS256 none], key: 'secret')).to eq(nil)
      end
    end

    context 'when payload is detached' do
      let(:encoded_token) { detached_payload_token.jwt }

      context 'when payload provided in separate' do
        before { token.encoded_payload = detached_payload_token.encoded_payload }
        it 'does not raise' do
          expect(token.verify_signature!(algorithm: 'HS256', key: 'secret')).to eq(nil)
        end
      end

      context 'when payload is not provided' do
        it 'raises VerificationError' do
          expect { token.verify_signature!(algorithm: 'HS256', key: 'secret') }.to raise_error(JWT::VerificationError, 'Signature verification failed')
        end
      end
    end

    context 'when key_finder is given' do
      it 'uses key provided by keyfinder' do
        expect(token.verify_signature!(algorithm: 'HS256', key_finder: ->(_token) { 'secret' })).to eq(nil)
      end

      it 'can utilize an array provided by keyfinder' do
        expect(token.verify_signature!(algorithm: 'HS256', key_finder: ->(_token) { %w[wrong secret] })).to eq(nil)
      end

      it 'accepts the token when one of several algorithms is allowed' do
        expect(token.verify_signature!(algorithm: %w[RS256 HS256], key_finder: ->(_token) { 'secret' })).to eq(nil)
      end

      it 'accepts algorithm names given as symbols and in a different case' do
        expect(token.verify_signature!(algorithm: :HS256, key_finder: ->(_token) { 'secret' })).to eq(nil)
        expect(token.verify_signature!(algorithm: 'hs256', key_finder: ->(_token) { 'secret' })).to eq(nil)
      end

      it 'accepts a custom algorithm object' do
        custom = Class.new do
          include JWT::JWA::SigningAlgorithm

          def alg
            'CUSTOM'
          end

          def sign(*)
            'signature'
          end

          def verify(*)
            true
          end
        end.new
        custom_token = JWT::Token.new(payload: payload).tap { |t| t.sign!(algorithm: custom, key: 'secret') }.jwt

        expect(described_class.new(custom_token).verify_signature!(algorithm: custom, key_finder: ->(_token) { 'secret' })).to eq(nil)
      end

      it 'reports an unknown algorithm as a configuration error' do
        expect { token.verify_signature!(algorithm: 'FOO', key_finder: ->(_token) { 'secret' }) }.to raise_error(JWT::VerificationKeyError, 'Algorithm not supported')
      end

      it 'does not load the JWKS through the JWK key finder' do
        loader = double('jwks loader')
        expect(loader).not_to receive(:call)

        expect { token.verify_signature!(algorithm: 'RS256', key_finder: JWT::JWK::KeyFinder.new(jwks: loader)) }.to raise_error(JWT::VerificationError, 'Signature verification failed')
      end

      context 'when the token algorithm is not allowed' do
        let(:key_finder) { ->(_token) { raise 'key finder should not be called' } }

        it 'raises without calling the key finder' do
          expect { token.verify_signature!(algorithm: 'RS256', key_finder: key_finder) }.to raise_error(JWT::VerificationError, 'Signature verification failed')
        end

        it 'is reported as invalid without calling the key finder' do
          expect(token.valid_signature?(algorithm: %w[RS256 RS512], key_finder: key_finder)).to eq(false)
          expect(token.valid?(signature: { algorithm: 'RS256', key_finder: key_finder })).to eq(false)
        end

        it 'clears an earlier successful verification' do
          token.verify_signature!(algorithm: 'HS256', key: 'secret')
          token.verify_claims!
          expect(token.payload).to eq(payload)

          expect(token.valid_signature?(algorithm: 'RS256', key_finder: key_finder)).to eq(false)
          expect { token.payload }.to raise_error(JWT::TokenError, 'Verify the token signature before accessing the payload')
        end
      end

      [{}, { 'alg' => nil }, { 'alg' => [] }, { 'alg' => 123 }, { 'alg' => true }, { 'alg' => {} }].each do |invalid_header|
        context "when the token header is #{invalid_header}" do
          let(:encoded_token) do
            encoded = JWT::Base64.url_encode(JSON.generate(invalid_header))
            "#{encoded}.#{JWT::Base64.url_encode('{}')}.signature"
          end

          it 'raises without calling the key finder' do
            key_finder = ->(_token) { raise 'key finder should not be called' }
            expect { token.verify_signature!(algorithm: 'RS256', key_finder: key_finder) }.to raise_error(JWT::VerificationError, 'Signature verification failed')
          end
        end
      end

      context 'when no algorithm is given and the key finder provides a JWK' do
        let(:jwk) { JWT::JWK.new(test_pkey('rsa-2048-private.pem'), alg: 'RS256') }
        let(:encoded_token) do
          JWT::Token.new(payload: payload)
                    .tap { |t| t.sign!(algorithm: 'RS256', key: jwk.signing_key) }
                    .jwt
        end

        it 'uses the JWK for verification' do
          expect(token.verify_signature!(algorithm: [], key_finder: ->(_token) { jwk })).to eq(nil)
        end
      end
    end

    context 'when neither key or key_finder is given' do
      it 'raises an ArgumentError' do
        expect { token.verify_signature!(algorithm: 'HS256') }.to raise_error(ArgumentError, 'Provide either key or key_finder, not both or neither')
      end
    end

    context 'when both key or key_finder is given' do
      it 'raises an ArgumentError' do
        expect { token.verify_signature!(algorithm: 'HS256', key: 'key', key_finder: 'finder') }.to raise_error(ArgumentError, 'Provide either key or key_finder, not both or neither')
      end
    end

    context 'when payload is not encoded' do
      let(:encoded_token) { 'eyJhbGciOiJIUzI1NiIsImI2NCI6ZmFsc2UsImNyaXQiOlsiYjY0Il19..A5dxf2s96_n5FLueVuW1Z_vh161FwXZC4YLPff6dmDY' }
      before { token.encoded_payload = '$.02' }

      let(:key) { Base64.urlsafe_decode64('AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow') }

      it 'does not raise' do
        expect(token.verify_signature!(algorithm: 'HS256', key: key)).to eq(nil)
      end
    end

    context 'when JWT::KeyFinder is used as a key_finder' do
      let(:jwk) { JWT::JWK.new(test_pkey('rsa-2048-private.pem')) }
      let(:encoded_token) do
        JWT::Token.new(payload: payload, header: { kid: jwk.kid })
                  .tap { |t| t.sign!(algorithm: 'RS256', key: jwk.signing_key) }
                  .jwt
      end

      it 'uses the keys provided by the JWK key finder' do
        key_finder = JWT::JWK::KeyFinder.new(jwks: JWT::JWK::Set.new(jwk))
        expect(token.verify_signature!(algorithm: 'RS256', key_finder: key_finder)).to eq(nil)
      end
    end

    context 'when RSA JWK is given as a key' do
      let(:jwk) { JWT::JWK.new(test_pkey('rsa-2048-private.pem'), alg: 'RS256') }
      let(:encoded_token) do
        JWT::Token.new(payload: payload)
                  .tap { |t| t.sign!(algorithm: 'RS256', key: jwk.signing_key) }
                  .jwt
      end

      context 'with empty algorithm array provided' do
        it 'uses the JWK for verification' do
          expect(token.verify_signature!(key: jwk, algorithm: [])).to eq(nil)
        end
      end

      context 'with algorithms supported by key provided' do
        it 'uses the JWK for verification' do
          expect(token.verify_signature!(algorithm: %w[RS256 RS512], key: jwk)).to eq(nil)
        end
      end

      context 'with algorithms not supported by key provided' do
        it 'raises JWT::VerificationKeyError' do
          expect { token.verify_signature!(algorithm: %w[RS384 RS512], key: jwk) }.to raise_error(JWT::VerificationKeyError, 'Provided JWKs do not support one of the specified algorithms: RS384, RS512')
        end
      end

      context 'with an algorithm given as a JWA object' do
        it 'uses the JWK for verification' do
          expect(token.verify_signature!(algorithm: JWT::JWA.resolve('RS256'), key: jwk)).to eq(nil)
        end
      end

      context 'with algorithms given as JWA objects not supported by key provided' do
        it 'raises JWT::VerificationKeyError naming the algorithms' do
          algorithms = %w[RS384 RS512].map { |alg| JWT::JWA.resolve(alg) }

          expect { token.verify_signature!(algorithm: algorithms, key: jwk) }.to raise_error(JWT::VerificationKeyError, 'Provided JWKs do not support one of the specified algorithms: RS384, RS512')
        end
      end

      context 'with an unsupported algorithm among algorithms not supported by key provided' do
        it 'raises JWT::VerificationKeyError naming every algorithm' do
          algorithms = [JWT::JWA.resolve('unknown'), 'RS512']

          expect { token.verify_signature!(algorithm: algorithms, key: jwk) }.to raise_error(JWT::VerificationKeyError, 'Provided JWKs do not support one of the specified algorithms: JWT::JWA::Unsupported, RS512')
        end
      end

      context 'with an algorithm given as a Symbol' do
        it 'uses the JWK for verification' do
          expect(token.verify_signature!(algorithm: :RS256, key: jwk)).to eq(nil)
        end
      end

      context 'with a JWK for another algorithm given first' do
        it 'uses the JWK that supports the algorithm' do
          es256_jwk = JWT::JWK.new(test_pkey('ec256-private.pem'), alg: 'ES256')

          expect(token.verify_signature!(algorithm: 'RS256', key: [es256_jwk, jwk])).to eq(nil)
        end
      end

      context 'with a JWK without alg given with the JWK that supports the algorithm' do
        let(:jwk_without_alg) { JWT::JWK.new(test_pkey('rsa-2048-wrong-public.pem')) }

        it 'skips the JWK without alg when it is given first' do
          expect(token.verify_signature!(algorithm: 'RS256', key: [jwk_without_alg, jwk])).to eq(nil)
        end

        it 'skips the JWK without alg when it is given last' do
          expect(token.verify_signature!(algorithm: 'RS256', key: [jwk, jwk_without_alg])).to eq(nil)
        end

        it 'skips the JWK without alg when no algorithm is given' do
          expect(token.verify_signature!(algorithm: [], key: [jwk_without_alg, jwk])).to eq(nil)
        end

        it 'skips the JWK without alg when a key finder returns both' do
          expect(token.verify_signature!(algorithm: 'RS256', key_finder: ->(_token) { [jwk_without_alg, jwk] })).to eq(nil)
        end
      end

      context 'with only a JWK without alg' do
        let(:jwk_without_alg) { JWT::JWK.new(test_pkey('rsa-2048-public.pem')) }

        it 'raises JWT::JWKError' do
          expect { token.verify_signature!(algorithm: 'RS256', key: jwk_without_alg) }.to raise_error(JWT::JWKError, 'Could not resolve the JWA, the "alg" parameter is missing')
        end

        it 'raises JWT::JWKError when no algorithm is given' do
          expect { token.verify_signature!(algorithm: [], key: jwk_without_alg) }.to raise_error(JWT::JWKError, 'Could not resolve the JWA, the "alg" parameter is missing')
        end
      end
    end
  end

  describe '#verify_claims!' do
    context 'when required_claims is passed' do
      it 'raises error' do
        expect { token.verify_claims!(required: ['exp']) }.to raise_error(JWT::MissingRequiredClaim, 'Missing required claim exp')
      end
    end

    context 'when known_crit is passed' do
      let(:header) { { 'crit' => ['urn:example:ext'], 'urn:example:ext' => true } }

      it 'accepts a crit header that lists only known extensions' do
        token.verify_signature!(algorithm: 'HS256', key: 'secret')

        expect { token.verify_claims!(:exp, known_crit: ['urn:example:ext']) }.not_to raise_error
        expect(token.payload).to eq(payload)
      end

      it 'rejects a crit header that lists an unknown extension' do
        expect { token.verify_claims!(:exp, known_crit: []) }.to raise_error(JWT::InvalidCritError, 'Crit header contains unknown extensions: urn:example:ext')
      end

      it 'reports the unknown extension as a claim error' do
        expect(token.claim_errors(known_crit: []).map(&:message)).to eq(['Crit header contains unknown extensions: urn:example:ext'])
      end

      it 'treats known_crit: nil as an empty list' do
        expect { token.verify_claims!(known_crit: nil) }.to raise_error(JWT::InvalidCritError, 'Crit header contains unknown extensions: urn:example:ext')
      end

      it 'is reflected by valid_claims?' do
        expect(token.valid_claims?(known_crit: [])).to be(false)
        expect(token.valid_claims?(known_crit: ['urn:example:ext'])).to be(true)
      end

      it 'is reflected by valid?' do
        expect(token.valid?(signature: { algorithm: 'HS256', key: 'secret' }, claims: { known_crit: [] })).to be(false)
        expect(token.valid?(signature: { algorithm: 'HS256', key: 'secret' }, claims: { known_crit: ['urn:example:ext'] })).to be(true)
      end
    end

    context 'exp claim' do
      let(:payload) { { 'exp' => Time.now.to_i - 10, 'pay' => 'load' } }

      it 'verifies the exp' do
        token.verify_claims!(required: ['exp'])
        expect { token.verify_claims!(exp: {}) }.to raise_error(JWT::ExpiredSignature, 'Signature has expired')
        token.verify_claims!(exp: { leeway: 1000 })
      end

      context 'when no claims are provided' do
        it 'raises ExpiredSignature error' do
          expect { token.verify_claims! }.to raise_error(JWT::ExpiredSignature, 'Signature has expired')
        end
      end

      context 'when claim validation skips verifying the exp claim' do
        it 'does not raise' do
          expect { token.verify_claims!({}) }.not_to raise_error
        end
      end

      context 'when claims given as symbol' do
        it 'validates the claim' do
          expect { token.verify_claims!(:exp) }.to raise_error(JWT::ExpiredSignature, 'Signature has expired')
        end
      end

      context 'when claims given as a list of symbols' do
        it 'validates the claim' do
          expect { token.verify_claims!(:exp, :nbf) }.to raise_error(JWT::ExpiredSignature, 'Signature has expired')
        end
      end

      context 'when claims given as a list of symbols and hashes' do
        it 'validates the claim' do
          expect { token.verify_claims!({ exp: { leeway: 1000 }, nbf: {} }, :exp, :nbf) }.to raise_error(JWT::ExpiredSignature, 'Signature has expired')
        end
      end

      context 'when payload is detached' do
        let(:encoded_token) { detached_payload_token.jwt }
        context 'when payload provided in separate' do
          before { token.encoded_payload = detached_payload_token.encoded_payload }
          it 'raises claim verification error' do
            expect { token.verify_claims!(:exp, :nbf) }.to raise_error(JWT::ExpiredSignature, 'Signature has expired')
          end
        end
        context 'when payload is not provided' do
          it 'raises decode error' do
            expect { token.verify_claims!(:exp, :nbf) }.to raise_error(JWT::MalformedTokenError, 'Encoded payload is empty')
          end
        end
      end
    end

    context 'when header contains crits header' do
      let(:header) { { crit: ['b64'] } }

      context 'when expected crits are missing' do
        it 'raises an error' do
          expect { token.verify_claims!(crit: ['other']) }.to raise_error(JWT::InvalidCritError, 'Crit header missing expected values: other')
        end
      end

      context 'when expected crits are present' do
        it 'passes verification' do
          expect { token.verify_claims!(crit: ['b64']) }.not_to raise_error
        end
      end
    end
  end

  context '#verify!' do
    context 'when key is valid' do
      it 'does not raise' do
        expect(token.verify!(signature: { algorithm: 'HS256', key: 'secret' })).to eq(nil)
      end
    end

    context 'when key is invalid' do
      it 'raises an error' do
        expect { token.verify!(signature: { algorithm: 'HS256', key: 'wrong' }) }.to raise_error(JWT::VerificationError, 'Signature verification failed')
      end
    end

    context 'when claims are invalid' do
      let(:payload) { { 'pay' => 'load', exp: Time.now.to_i - 1000 } }

      it 'raises an error' do
        expect do
          token.verify!(signature: { algorithm: 'HS256', key: 'secret' },
                        claims: { exp: { leeway: 900 } })
        end.to raise_error(JWT::ExpiredSignature, 'Signature has expired')
      end
    end
  end

  context '#valid?' do
    context 'when key is valid' do
      it 'returns true' do
        expect(token.valid?(signature: { algorithm: 'HS256', key: 'secret' })).to be(true)
      end
    end

    context 'when key is invalid' do
      it 'returns false' do
        expect(token.valid?(signature: { algorithm: 'HS256', key: 'wrong' })).to be(false)
      end
    end

    context 'when claims are provided as an array' do
      it 'returns true' do
        expect(
          token.valid?(signature: { algorithm: 'HS256', key: 'secret' }, claims: [:exp])
        ).to be(true)
      end
    end

    context 'when claims are invalid' do
      let(:payload) { { 'pay' => 'load', exp: Time.now.to_i - 1000 } }

      it 'returns false' do
        expect(
          token.valid?(signature: { algorithm: 'HS256', key: 'secret' },
                       claims: { exp: { leeway: 900 } })
        ).to be(false)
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

      context 'when no claims are provided' do
        it 'validates the exp claim and returns false' do
          expect(token.valid_claims?).to be(false)
        end
      end

      context 'when claim validation skips verifying the exp claim' do
        it 'returns true' do
          expect(token.valid_claims?({})).to be(true)
        end
      end
    end

    context 'when payload is detached and not provided' do
      let(:encoded_token) { detached_payload_token.jwt }

      it 'returns false instead of raising' do
        expect(token.valid_claims?(:exp)).to be(false)
      end
    end

    context 'when payload is not valid JSON' do
      let(:encoded_token) do
        header_segment = Base64.urlsafe_encode64('{"alg":"HS256"}', padding: false)
        payload_segment = Base64.urlsafe_encode64('not json', padding: false)
        signature = Base64.urlsafe_encode64(OpenSSL::HMAC.digest('SHA256', 'secret', "#{header_segment}.#{payload_segment}"), padding: false)
        [header_segment, payload_segment, signature].join('.')
      end

      it 'returns false instead of raising' do
        expect(token.valid_claims?(:exp)).to be(false)
      end

      it 'makes #valid? return false even though the signature is valid' do
        expect(token.valid_signature?(algorithm: 'HS256', key: 'secret')).to be(true)
        expect(token.valid?(signature: { algorithm: 'HS256', key: 'secret' })).to be(false)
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

    context 'when payload is detached and not provided' do
      let(:encoded_token) { detached_payload_token.jwt }

      it 'reports the decoding problem instead of raising' do
        expect(token.claim_errors(:exp).map(&:message)).to eq(['Encoded payload is empty'])
      end
    end
  end

  describe 'integration use-cases' do
    context 'simple verify HS256 with defaults' do
      let(:encoded_token) do
        JWT::Token.new(payload: { 'pay' => 'load' })
                  .tap { |t| t.sign!(algorithm: 'HS256', key: 'secret_signing_key') }
                  .jwt
      end

      it 'protects the user from unverified payload access' do
        token = described_class.new(encoded_token)

        expect(token.unverified_payload).to eq({ 'pay' => 'load' })
        expect(token.header).to eq({ 'alg' => 'HS256' })

        expect { token.payload }.to raise_error(JWT::TokenError, 'Verify the token signature before accessing the payload')

        expect(token.valid_signature?(algorithm: 'HS256', key: 'invalid_signing_key')).to be(false)
        expect { token.payload }.to raise_error(JWT::TokenError, 'Verify the token signature before accessing the payload')

        expect(token.valid_signature?(algorithm: 'HS256', key: 'secret_signing_key')).to be(true)
        expect { token.payload }.to raise_error(JWT::TokenError, 'Verify the token claims before accessing the payload')

        expect(token.valid_claims?(iss: 'issuer')).to be(false)
        expect { token.payload }.to raise_error(JWT::TokenError, 'Verify the token claims before accessing the payload')

        expect(token.valid_claims?).to be(true)
        expect(token.payload).to eq({ 'pay' => 'load' })

        token = described_class.new(encoded_token)

        expect(token.valid?(signature: { algorithm: 'HS256', key: 'invalid_signing_key' })).to be(false)
        expect { token.payload }.to raise_error(JWT::TokenError, 'Verify the token signature before accessing the payload')

        expect(token.valid?(signature: { algorithm: 'HS256', key: 'secret_signing_key' })).to be(true)
        expect(token.payload).to eq({ 'pay' => 'load' })
      end
    end
  end

  describe 'strict_base64url' do
    let(:hmac_secret) { 'a' * 32 }
    let(:parts) { ['{"alg":"HS256","kid":"??"}', '{"sub":"?>?>"}'] }
    let(:encodings) do
      {
        base64url: ->(data) { Base64.urlsafe_encode64(data, padding: false) },
        padded: ->(data) { Base64.urlsafe_encode64(data) },
        standard: ->(data) { Base64.strict_encode64(data).delete('=') }
      }
    end
    let(:canonical_token) { token_with(nil, :base64url) }

    def token_with(part_index, encoding)
      encode = ->(index, data) { encodings.fetch(index == part_index ? encoding : :base64url).call(data) }
      signing_input = parts.each_with_index.map { |data, index| encode.call(index, data) }.join('.')
      "#{signing_input}.#{encode.call(2, OpenSSL::HMAC.digest('SHA256', hmac_secret, signing_input))}"
    end

    def decode(jwt, **options)
      described_class.new(jwt, **options).tap { |t| t.verify_signature!(algorithm: 'HS256', key: hmac_secret) }.unverified_payload
    end

    it 'accepts a token written in unpadded base64url' do
      expect(decode(canonical_token, strict_base64url: true)).to eq('sub' => '?>?>')
    end

    { 0 => 'header', 1 => 'payload', 2 => 'signature' }.each do |index, part|
      { padded: 'padded', standard: 'in the standard alphabet' }.each do |encoding, description|
        context "when the #{part} is #{description}" do
          let(:jwt) { token_with(index, encoding) }

          it 'is accepted by default' do
            expect(jwt).not_to eq(canonical_token)
            expect(decode(jwt)).to eq('sub' => '?>?>')
          end

          it 'is rejected with strict_base64url' do
            expect { decode(jwt, strict_base64url: true) }.to raise_error(JWT::Base64DecodeError, 'Invalid base64 encoding')
          end
        end
      end
    end

    it 'rejects a padded detached payload' do
      token = described_class.new(detached_payload_token.jwt, strict_base64url: true)
      token.encoded_payload = "#{detached_payload_token.encoded_payload}="

      expect { token.unverified_payload }.to raise_error(JWT::Base64DecodeError, 'Invalid base64 encoding')
    end

    it 'does not check a payload that is not encoded' do
      token = described_class.new('eyJhbGciOiJIUzI1NiIsImI2NCI6ZmFsc2UsImNyaXQiOlsiYjY0Il19..signature', strict_base64url: true)
      token.encoded_payload = '{"foo": "bar"}'

      expect(token.unverified_payload).to eq({ 'foo' => 'bar' })
    end
  end
end
