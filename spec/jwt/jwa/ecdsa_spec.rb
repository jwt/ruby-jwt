# frozen_string_literal: true

RSpec.describe JWT::JWA::Ecdsa do
  describe '.curve_by_name' do
    subject { described_class.curve_by_name(curve_name) }

    context 'when secp256r1 is given' do
      let(:curve_name) { 'secp256r1' }
      it { is_expected.to eq(algorithm: 'ES256', digest: 'sha256') }
    end

    context 'when prime256v1 is given' do
      let(:curve_name) { 'prime256v1' }
      it { is_expected.to eq(algorithm: 'ES256', digest: 'sha256') }
    end

    context 'when secp521r1 is given' do
      let(:curve_name) { 'secp521r1' }
      it { is_expected.to eq(algorithm: 'ES512', digest: 'sha512') }
    end

    context 'when secp256k1 is given' do
      let(:curve_name) { 'secp256k1' }
      it { is_expected.to eq(algorithm: 'ES256K', digest: 'sha256') }
    end

    context 'when unknown is given' do
      let(:curve_name) { 'unknown' }
      it 'raises an error' do
        expect { subject }.to raise_error(JWT::UnsupportedEcdsaCurve)
      end
    end
  end

  let(:ecdsa_key) { test_pkey('ec256-private.pem') }
  let(:data) { 'test data' }
  let(:instance) { described_class.new('ES256', 'sha256') }
  let(:signature) { instance.sign(data: data, signing_key: ecdsa_key) }

  describe '#verify' do
    context 'when the verification key is valid' do
      it 'returns true for a valid signature' do
        expect(instance.verify(data: data, signature: signature, verification_key: ecdsa_key)).to be(true)
      end

      it 'returns false for an invalid signature' do
        expect(instance.verify(data: data, signature: 'invalid_signature', verification_key: ecdsa_key)).to be(false)
      end
    end

    context 'when verification results in a OpenSSL::PKey::PKeyError error' do
      it 'raises a JWT::VerificationError' do
        allow(ecdsa_key).to receive(:dsa_verify_asn1).and_raise(OpenSSL::PKey::PKeyError.new('Error'))
        expect do
          instance.verify(data: data, signature: signature, verification_key: ecdsa_key)
        end.to raise_error(JWT::VerificationError, 'Signature verification raised')
      end
    end

    context 'when the verification key is not an OpenSSL::PKey::EC instance' do
      it 'raises a JWT::VerificationKeyError' do
        expect do
          instance.verify(data: data, signature: '', verification_key: 'not_a_key')
        end.to raise_error(JWT::VerificationKeyError, 'The given key is a String. It has to be an OpenSSL::PKey::EC instance')
      end
    end

    context 'when the verification key is a point' do
      it 'verifies the signature' do
        expect(ecdsa_key.public_key).to be_a(OpenSSL::PKey::EC::Point)
        expect(instance.verify(data: data, signature: signature, verification_key: ecdsa_key.public_key)).to be(true)
      end
    end

    {
      'ES256' => ['prime256v1', 'sha256', 32],
      'ES384' => ['secp384r1', 'sha384', 48],
      'ES512' => ['secp521r1', 'sha512', 66],
      'ES256K' => ['secp256k1', 'sha256', 32]
    }.each do |alg, (curve, digest, size)|
      context "when an #{alg} signature has the wrong length" do
        let(:ecdsa_key) { OpenSSL::PKey::EC.generate(curve) }
        let(:instance) { described_class.new(alg, digest) }

        it 'rejects zero bytes inserted between R and S' do
          padded = signature[0, size] + ("\x00".b * 10) + signature[size..-1]

          expect(instance.verify(data: data, signature: padded, verification_key: ecdsa_key)).to be(false)
        end

        it 'rejects a trailing byte' do
          expect(instance.verify(data: data, signature: "#{signature}\x00".b, verification_key: ecdsa_key)).to be(false)
        end
      end
    end

    context 'when an ES512 signature is shortened by dropping a leading zero byte of S' do
      let(:ecdsa_key) { OpenSSL::PKey::EC.generate('secp521r1') }
      let(:instance) { described_class.new('ES512', 'sha512') }

      it 'rejects the signature' do
        # S is 66 octets for P-521, and its first octet is zero about half of the time.
        signed_data, full_signature = (1..1000).lazy.map { |i| ["test data #{i}", instance.sign(data: "test data #{i}", signing_key: ecdsa_key)] }
                                               .find { |_, candidate| candidate.getbyte(66).zero? }
        shortened = full_signature[0, 66] + full_signature[67..-1]

        expect(instance.verify(data: signed_data, signature: full_signature, verification_key: ecdsa_key)).to be(true)
        expect(instance.verify(data: signed_data, signature: shortened, verification_key: ecdsa_key)).to be(false)
      end
    end
  end

  describe '#sign' do
    context 'when the signing key is valid' do
      it 'returns a valid signature' do
        expect(signature).to be_a(String)
        expect(signature.length).to be > 0
      end
    end

    context 'when the signing key is a public key' do
      it 'raises a JWT::EncodeError' do
        public_key = test_pkey('ec256-public.pem')
        expect do
          instance.sign(data: data, signing_key: public_key)
        end.to raise_error(JWT::EncodeError, 'The given key is not a private key')
      end
    end

    context 'when the signing key is not an OpenSSL::PKey::EC instance' do
      it 'raises a JWT::EncodeError' do
        expect do
          instance.sign(data: data, signing_key: 'not_a_key')
        end.to raise_error(JWT::EncodeError, 'The given key is a String. It has to be an OpenSSL::PKey::EC instance')
      end
    end

    context 'when the signing key uses an unsupported curve' do
      it 'raises a JWT::EncodeError' do
        invalid_key = OpenSSL::PKey::EC.generate('sect571r1')
        expect do
          instance.sign(data: data, signing_key: invalid_key)
        end.to raise_error(JWT::EncodeError, "The ECDSA curve 'sect571r1' is not supported")
      end
    end

    context 'when the signing key is for another curve' do
      it 'raises a JWT::EncodeError' do
        other_curve_key = OpenSSL::PKey::EC.generate('secp384r1')
        expect do
          instance.sign(data: data, signing_key: other_curve_key)
        end.to raise_error(JWT::EncodeError, 'payload algorithm is ES256 but ES384 signing key was provided')
      end
    end

    context 'when OpenSSL fails to sign' do
      it 'raises a JWT::EncodeError' do
        allow(ecdsa_key).to receive(:dsa_sign_asn1).and_raise(OpenSSL::PKey::PKeyError, 'provider failure')

        expect do
          instance.sign(data: data, signing_key: ecdsa_key)
        end.to raise_error(JWT::EncodeError, 'Signing failed: provider failure')
      end
    end
  end
end
