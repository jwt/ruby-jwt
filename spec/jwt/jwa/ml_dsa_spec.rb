# frozen_string_literal: true

RSpec.describe JWT::JWA::MlDsa do
  before do |example|
    skip 'ML-DSA requires OpenSSL 3.5 or later' unless ml_dsa_supported? || example.metadata[:without_ml_dsa]
  end

  let(:data) { 'test data' }
  let(:instance) { described_class.new('ML-DSA-65') }
  let(:private_key) { test_ml_dsa_key('ML-DSA-65') }
  let(:public_key) { OpenSSL::PKey.read(private_key.public_to_der) }

  %w[ML-DSA-44 ML-DSA-65 ML-DSA-87].each do |alg|
    context "with #{alg}" do
      let(:private_key) { test_ml_dsa_key(alg) }

      it 'is registered', :without_ml_dsa do
        expect(JWT::JWA.find(alg)).to be_a(described_class)
        expect(JWT::JWA.find(alg).alg).to eq(alg)
      end

      it 'signs and verifies a token' do
        token = JWT.encode({ 'data' => 'test' }, private_key, alg)

        expect(JWT.decode(token, public_key, true, algorithm: alg)).to eq([{ 'data' => 'test' }, { 'alg' => alg }])
      end

      it 'produces signatures of the size given in RFC 9964' do
        signature = JWT::JWA.find(alg).sign(data: data, signing_key: private_key)

        expect(signature.bytesize).to eq({ 'ML-DSA-44' => 2420, 'ML-DSA-65' => 3309, 'ML-DSA-87' => 4627 }.fetch(alg))
      end

      it 'creates the example key from RFC 9964 from its seed' do
        jwk = rfc9964_example(alg)['jwk']
        key = described_class.create_private_key(alg, JWT::Base64.url_decode(jwk['priv']))

        expect(described_class.key_algorithm(key)).to eq(alg)
        expect(described_class.public_key_bytes(key)).to eq(JWT::Base64.url_decode(jwk['pub']))
        expect(described_class.seed(key)).to eq(JWT::Base64.url_decode(jwk['priv']))
      end

      it 'verifies the example from RFC 9964' do
        example = rfc9964_example(alg)
        # The payload of the example is text and not JSON, so we can't use JWT.decode
        token = JWT::EncodedToken.new(example['jws'])

        expect(token.header).to eq('alg' => alg, 'kid' => example['jwk']['kid'])
        expect(token.valid_signature?(algorithm: alg, key: JWT::JWK.import(example['jwk']))).to be(true)
        expect(JWT::Base64.url_decode(token.encoded_payload).force_encoding('UTF-8')).to eq('It’s a dangerous business, Frodo, going out your door.')
      end

      it 'does not verify the example from RFC 9964 when the signature was changed' do
        example = rfc9964_example(alg)
        header, payload, signature = example['jws'].split('.')
        signature = JWT::Base64.url_decode(signature)
        signature.setbyte(100, signature.getbyte(100) ^ 1)
        token = JWT::EncodedToken.new([header, payload, JWT::Base64.url_encode(signature)].join('.'))

        expect(token.valid_signature?(algorithm: alg, key: JWT::JWK.import(example['jwk']))).to be(false)
      end
    end
  end

  context 'with the ML-DSA-44 example from RFC 9964 and the ML-DSA-65 example key' do
    let(:token) { JWT::EncodedToken.new(rfc9964_example('ML-DSA-44')['jws']) }
    let(:jwk) { JWT::JWK.import(rfc9964_example('ML-DSA-65')['jwk']) }

    it 'does not verify with the JWK' do
      expect do
        token.valid_signature?(algorithm: 'ML-DSA-44', key: jwk)
      end.to raise_error(JWT::VerificationKeyError, 'Provided JWKs do not support one of the specified algorithms: ML-DSA-44')
    end

    it 'does not verify with the OpenSSL key' do
      expect do
        token.valid_signature?(algorithm: 'ML-DSA-44', key: jwk.verify_key)
      end.to raise_error(JWT::IncorrectAlgorithm, 'payload algorithm is ML-DSA-44 but ML-DSA-65 verification key was provided')
    end
  end

  it 'does not verify a token signed by another key' do
    token = JWT.encode({ 'data' => 'test' }, OpenSSL::PKey.generate_key('ML-DSA-65'), 'ML-DSA-65')

    expect { JWT.decode(token, public_key, true, algorithm: 'ML-DSA-65') }.to raise_error(JWT::VerificationError, 'Signature verification failed')
  end

  describe '#verify' do
    let(:signature) { instance.sign(data: data, signing_key: private_key) }

    it 'returns true for a valid signature' do
      expect(instance.verify(data: data, signature: signature, verification_key: public_key)).to be(true)
    end

    it 'returns false when the data was changed' do
      expect(instance.verify(data: 'other data', signature: signature, verification_key: public_key)).to be(false)
    end

    it 'returns false when the signature was changed' do
      signature.setbyte(0, signature.getbyte(0) ^ 1)

      expect(instance.verify(data: data, signature: signature, verification_key: public_key)).to be(false)
    end

    it 'returns false for signatures of the wrong length' do
      expect(instance.verify(data: data, signature: signature[0..-2], verification_key: public_key)).to be(false)
      expect(instance.verify(data: data, signature: "#{signature}\0", verification_key: public_key)).to be(false)
      expect(instance.verify(data: data, signature: '', verification_key: public_key)).to be(false)
    end

    it 'does not give OpenSSL a signature of the wrong length' do
      allow(public_key).to receive(:verify).and_call_original
      instance.verify(data: data, signature: signature[0..-2], verification_key: public_key)

      expect(public_key).not_to have_received(:verify)
    end

    context 'when OpenSSL fails to verify' do
      it 'raises a JWT::VerificationError' do
        allow(public_key).to receive(:verify).and_raise(OpenSSL::PKey::PKeyError, 'provider failure')

        expect do
          instance.verify(data: data, signature: signature, verification_key: public_key)
        end.to raise_error(JWT::VerificationError, 'Signature verification raised')
      end
    end

    context 'when the verification key is not an OpenSSL key' do
      it 'raises a JWT::VerificationKeyError' do
        expect do
          instance.verify(data: data, signature: signature, verification_key: 'not_a_key')
        end.to raise_error(JWT::VerificationKeyError, 'The given key is a String. It has to be an ML-DSA OpenSSL::PKey::PKey instance')
      end
    end

    context 'when the verification key is not an ML-DSA key' do
      it 'raises a JWT::VerificationKeyError' do
        expect do
          instance.verify(data: data, signature: signature, verification_key: test_pkey('rsa-2048-public.pem'))
        end.to raise_error(JWT::VerificationKeyError, 'The given key is a OpenSSL::PKey::RSA. It has to be an ML-DSA OpenSSL::PKey::PKey instance')
      end

      it 'raises a JWT::VerificationKeyError for another generic OpenSSL::PKey::PKey' do
        expect do
          instance.verify(data: data, signature: signature, verification_key: OpenSSL::PKey.generate_key('ED25519'))
        end.to raise_error(JWT::VerificationKeyError, 'The given key is a OpenSSL::PKey::PKey. It has to be an ML-DSA OpenSSL::PKey::PKey instance')
      end
    end

    context 'when the verification key is for another parameter set' do
      it 'raises a JWT::IncorrectAlgorithm' do
        expect do
          instance.verify(data: data, signature: signature, verification_key: test_ml_dsa_key('ML-DSA-44'))
        end.to raise_error(JWT::IncorrectAlgorithm, 'payload algorithm is ML-DSA-65 but ML-DSA-44 verification key was provided')
      end
    end
  end

  describe '#sign' do
    context 'when the signing key is a public key' do
      it 'raises a JWT::EncodeError' do
        expect do
          instance.sign(data: data, signing_key: public_key)
        end.to raise_error(JWT::EncodeError, 'The given key is not a private key')
      end
    end

    context 'when OpenSSL fails to sign with a private key' do
      it 'raises a JWT::EncodeError' do
        allow(private_key).to receive(:sign).and_raise(OpenSSL::PKey::PKeyError, 'provider failure')

        expect do
          instance.sign(data: data, signing_key: private_key)
        end.to raise_error(JWT::EncodeError, 'Signing failed: provider failure')
      end
    end

    it 'does not serialize the private key' do
      allow(private_key).to receive(:private_to_der).and_call_original
      instance.sign(data: data, signing_key: private_key)

      expect(private_key).not_to have_received(:private_to_der)
    end

    context 'when the signing key is not an OpenSSL key' do
      it 'raises a JWT::EncodeError' do
        expect do
          instance.sign(data: data, signing_key: 'not_a_key')
        end.to raise_error(JWT::EncodeError, 'The given key is a String. It has to be an ML-DSA OpenSSL::PKey::PKey instance')
      end
    end

    context 'when the signing key is not an ML-DSA key' do
      it 'raises a JWT::EncodeError' do
        expect do
          instance.sign(data: data, signing_key: test_pkey('ec256-private.pem'))
        end.to raise_error(JWT::EncodeError, 'The given key is a OpenSSL::PKey::EC. It has to be an ML-DSA OpenSSL::PKey::PKey instance')
      end
    end

    context 'when the signing key is for another parameter set' do
      it 'raises a JWT::EncodeError' do
        expect do
          instance.sign(data: data, signing_key: test_ml_dsa_key('ML-DSA-87'))
        end.to raise_error(JWT::EncodeError, 'payload algorithm is ML-DSA-65 but ML-DSA-87 signing key was provided')
      end
    end
  end

  describe '.supported?', :without_ml_dsa do
    # The answer is memoized, so forget it before and after
    around do |example|
      described_class.remove_instance_variable(:@supported) if described_class.instance_variable_defined?(:@supported)
      example.run
      described_class.remove_instance_variable(:@supported) if described_class.instance_variable_defined?(:@supported)
    end

    it 'is false when OpenSSL cannot generate an ML-DSA key' do
      allow(OpenSSL::PKey).to receive(:generate_key).and_raise(OpenSSL::PKey::PKeyError, 'unsupported')

      expect(described_class.supported?).to be(false)
    end

    it 'only asks OpenSSL once' do
      allow(OpenSSL::PKey).to receive(:generate_key).and_raise(OpenSSL::PKey::PKeyError, 'unsupported')
      2.times { described_class.supported? }

      expect(OpenSSL::PKey).to have_received(:generate_key).once
    end
  end

  describe '.key_algorithm' do
    it 'returns nil for a key that OpenSSL cannot encode' do
      expect(described_class.key_algorithm(OpenSSL::PKey::EC.new('prime256v1'))).to be_nil
    end
  end

  describe '.seed' do
    # Every byte is different, so that a seed in the wrong order doesn't pass
    let(:seed) { (0...32).to_a.pack('C*') }
    let(:private_key) { described_class.create_private_key('ML-DSA-44', seed) }
    let(:private_key_info) { OpenSSL::ASN1.decode(private_key.private_to_der) }
    let(:expanded_key) { OpenSSL::ASN1.decode(private_key_info.value[2].value).value.last }

    def key_with_private_key(encoded)
      private_key_info.value[2].value = encoded
      instance_double(OpenSSL::PKey::PKey, private_to_der: private_key_info.to_der)
    end

    it 'reads the format that OpenSSL writes by default' do
      expect(described_class.seed(private_key)).to eq(seed)
    end

    it 'reads the seed that the key was created from' do
      generated = OpenSSL::PKey.generate_key('ML-DSA-44')
      recreated = described_class.create_private_key('ML-DSA-44', described_class.seed(generated))

      expect(recreated.private_to_der).to eq(generated.private_to_der)
    end

    it 'reads the private key when something comes after it' do
      private_key_info.value << OpenSSL::ASN1::ASN1Data.new([], 0, :CONTEXT_SPECIFIC)
      key = instance_double(OpenSSL::PKey::PKey, private_to_der: private_key_info.to_der)

      expect(described_class.seed(key)).to eq(seed)
    end

    it 'reads the format with only the seed' do
      key = key_with_private_key(OpenSSL::ASN1::OctetString(seed, 0, :IMPLICIT).to_der)

      expect(described_class.seed(key)).to eq(seed)
    end

    it 'reads the seed without the ASN.1 around it' do
      expect(described_class.seed(key_with_private_key(seed))).to eq(seed)
    end

    it 'reads a seed without the ASN.1 around it that looks like ASN.1' do
      lookalike = "\x80\x1e".b + seed[2..-1]

      expect(described_class.seed(key_with_private_key(lookalike))).to eq(lookalike)
    end

    it 'returns nil for the format with only the expanded key' do
      expect(described_class.seed(key_with_private_key(expanded_key.to_der))).to be_nil
    end

    it 'returns nil for the expanded key without the ASN.1 around it' do
      expect(described_class.seed(key_with_private_key(expanded_key.value))).to be_nil
    end

    it 'returns nil for a seed of the wrong size' do
      key = key_with_private_key(OpenSSL::ASN1::OctetString(seed[0, 16], 0, :IMPLICIT).to_der)

      expect(described_class.seed(key)).to be_nil
    end

    it 'returns nil for another context-specific tag' do
      key = key_with_private_key(OpenSSL::ASN1::OctetString(seed, 1, :IMPLICIT).to_der)

      expect(described_class.seed(key)).to be_nil
    end

    it 'returns nil for a sequence that does not start with a seed' do
      key = key_with_private_key(OpenSSL::ASN1::Sequence([OpenSSL::ASN1::Integer(5)]).to_der)

      expect(described_class.seed(key)).to be_nil
    end

    it 'returns nil for a public key' do
      expect(described_class.seed(OpenSSL::PKey.read(private_key.public_to_der))).to be_nil
    end
  end
end
