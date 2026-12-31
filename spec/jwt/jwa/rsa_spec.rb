# frozen_string_literal: true

RSpec.describe JWT::JWA::Rsa do
  let(:rsa_key) { test_pkey('rsa-2048-private.pem') }
  let(:data) { 'test data' }
  let(:rsa_instance) { described_class.new('RS256') }

  describe '#initialize' do
    it 'initializes with the correct algorithm and digest' do
      expect(rsa_instance.instance_variable_get(:@alg)).to eq('RS256')
      expect(rsa_instance.send(:digest)).to eq('SHA256')
    end
  end

  describe '#sign' do
    context 'with a valid RSA key' do
      it 'signs the data' do
        signature = rsa_instance.sign(data: data, signing_key: rsa_key)
        expect(signature).not_to be_nil
      end
    end

    context 'with a key length less than 2048 bits' do
      let(:rsa_key) { OpenSSL::PKey::RSA.generate(1024) }

      it 'raises an error' do
        expect do
          rsa_instance.sign(data: data, signing_key: rsa_key)
        end.to raise_error(JWT::EncodeError, 'The key length must be greater than or equal to 2048 bits')
      end
    end

    context 'with a 2047-bit key' do
      let(:rsa_key) { OpenSSL::PKey::RSA.generate(2047) }

      it 'raises an error' do
        expect do
          rsa_instance.sign(data: data, signing_key: rsa_key)
        end.to raise_error(JWT::EncodeError, 'The key length must be greater than or equal to 2048 bits')
      end

      context 'when rsa_min_key_bits is configured to 2047' do
        before { JWT.configuration.rsa_min_key_bits = 2047 }

        it 'signs the data' do
          signature = rsa_instance.sign(data: data, signing_key: rsa_key)

          expect(rsa_instance.verify(data: data, signature: signature, verification_key: rsa_key.public_key)).to be(true)
        end

        it 'raises an error for a shorter key' do
          expect do
            rsa_instance.sign(data: data, signing_key: OpenSSL::PKey::RSA.generate(1024))
          end.to raise_error(JWT::EncodeError, 'The key length must be greater than or equal to 2047 bits')
        end
      end
    end

    context 'with an invalid key' do
      it 'raises an error' do
        expect do
          rsa_instance.sign(data: data, signing_key: 'invalid_key')
        end.to raise_error(JWT::EncodeError, /The given key is a String. It has to be an OpenSSL::PKey::RSA instance/)
      end
    end

    context 'with a public key' do
      it 'raises an error' do
        expect do
          rsa_instance.sign(data: data, signing_key: test_pkey('rsa-2048-public.pem'))
        end.to raise_error(JWT::EncodeError, 'The given key is not a private key')
      end
    end

    context 'when OpenSSL fails to sign' do
      it 'raises a JWT::EncodeError' do
        allow(rsa_key).to receive(:sign).and_raise(OpenSSL::PKey::PKeyError, 'provider failure')

        expect do
          rsa_instance.sign(data: data, signing_key: rsa_key)
        end.to raise_error(JWT::EncodeError, 'Signing failed: provider failure')
      end
    end
  end

  describe '#verify' do
    let(:signature) { rsa_instance.sign(data: data, signing_key: rsa_key) }

    context 'with a valid RSA key' do
      it 'returns true' do
        expect(rsa_instance.verify(data: data, signature: signature, verification_key: rsa_key)).to be(true)
      end
    end

    context 'with an invalid signature' do
      it 'returns false' do
        expect(rsa_instance.verify(data: data, signature: 'invalid_signature', verification_key: rsa_key)).to be(false)
      end
    end

    context 'with an invalid key' do
      it 'returns false' do
        expect(rsa_instance.verify(data: data, signature: 'invalid_signature', verification_key: OpenSSL::PKey::RSA.generate(2048))).to be(false)
      end
    end

    context 'when the signature has the wrong length' do
      # About one signature in 256 starts with a zero byte.
      def signed_with_leading_zero(instance)
        (1..10_000).each do |i|
          signed_data = "test data #{i}"
          signature = instance.sign(data: signed_data, signing_key: rsa_key)
          return [signed_data, signature] if signature.getbyte(0).zero?
        end
        raise 'No signature started with a zero byte'
      end

      it 'rejects a signature with its leading zero byte removed' do
        signed_data, signature = signed_with_leading_zero(rsa_instance)

        expect(rsa_instance.verify(data: signed_data, signature: signature, verification_key: rsa_key)).to be(true)
        expect(rsa_instance.verify(data: signed_data, signature: signature[1..-1], verification_key: rsa_key)).to be(false)
      end

      it 'rejects a signature with a zero byte added in front' do
        expect(rsa_instance.verify(data: data, signature: "\x00#{signature}".b, verification_key: rsa_key)).to be(false)
      end
    end

    context 'when deprecation warnings are printed' do
      before { JWT.configuration.deprecation_warnings = :warn }

      it 'prints a deprecation warning for a key shorter than 2048 bits' do
        short_key = OpenSSL::PKey::RSA.generate(1024)
        short_signature = short_key.sign(OpenSSL::Digest.new('SHA256'), data)

        expect do
          expect(rsa_instance.verify(data: data, signature: short_signature, verification_key: short_key.public_key)).to be(true)
        end.to output(/\[DEPRECATION WARNING\] Verifying with RSA keys shorter than 2048 bits is deprecated/).to_stderr
      end

      it 'prints no warning for a key shorter than 2048 bits when the signature does not verify' do
        short_key = OpenSSL::PKey::RSA.generate(1024)

        expect do
          expect(rsa_instance.verify(data: data, signature: 'invalid_signature', verification_key: short_key.public_key)).to be(false)
        end.not_to output.to_stderr
      end

      it 'prints no warning for a 2048-bit key' do
        expect { rsa_instance.verify(data: data, signature: signature, verification_key: rsa_key) }.not_to output.to_stderr
      end

      context 'with a 2047-bit key' do
        let(:short_key) { OpenSSL::PKey::RSA.generate(2047) }
        let(:short_signature) { short_key.sign(OpenSSL::Digest.new('SHA256'), data) }

        it 'prints a deprecation warning' do
          expect do
            expect(rsa_instance.verify(data: data, signature: short_signature, verification_key: short_key.public_key)).to be(true)
          end.to output(/\[DEPRECATION WARNING\] Verifying with RSA keys shorter than 2048 bits is deprecated/).to_stderr
        end

        it 'prints no warning when rsa_min_key_bits is configured to 2047' do
          JWT.configuration.rsa_min_key_bits = 2047

          expect do
            expect(rsa_instance.verify(data: data, signature: short_signature, verification_key: short_key.public_key)).to be(true)
          end.not_to output.to_stderr
        end
      end

      it 'prints a deprecation warning for a key shorter than the configured rsa_min_key_bits' do
        signature
        JWT.configuration.rsa_min_key_bits = 4096

        expect do
          expect(rsa_instance.verify(data: data, signature: signature, verification_key: rsa_key)).to be(true)
        end.to output(/\[DEPRECATION WARNING\] Verifying with RSA keys shorter than 4096 bits is deprecated/).to_stderr
      end
    end

    context 'when the verification key is not an OpenSSL::PKey::RSA instance' do
      it 'raises a JWT::VerificationKeyError' do
        expect do
          rsa_instance.verify(data: data, signature: signature, verification_key: 'not_a_key')
        end.to raise_error(JWT::VerificationKeyError, 'The given key is a String. It has to be an OpenSSL::PKey::RSA instance')
      end
    end
  end
end
