# frozen_string_literal: true

RSpec.describe JWT::JWK::AKP do
  before do |example|
    skip 'ML-DSA requires OpenSSL 3.5 or later' unless ml_dsa_supported? || example.metadata[:without_ml_dsa]
  end

  let(:alg) { 'ML-DSA-65' }
  let(:private_key) { test_ml_dsa_key(alg) }
  let(:public_key) { OpenSSL::PKey.read(private_key.public_to_der) }
  let(:example_jwk) { rfc9964_example(alg)['jwk'] }
  let(:public_example_jwk) { example_jwk.reject { |k, _| k == 'priv' } }

  describe '.new' do
    subject(:jwk) { described_class.new(keypair) }

    context 'when a private key is given' do
      let(:keypair) { private_key }

      it 'creates an instance of the class' do
        expect(jwk).to be_a(described_class)
        expect(jwk.private?).to eq(true)
        expect(jwk[:alg]).to eq(alg)
      end
    end

    context 'when a public key is given' do
      let(:keypair) { public_key }

      it 'creates an instance of the class' do
        expect(jwk).to be_a(described_class)
        expect(jwk.private?).to eq(false)
        expect(jwk[:alg]).to eq(alg)
      end
    end

    context 'when a number is given' do
      let(:keypair) { 1234 }

      it 'raises an argument error' do
        expect { jwk }.to raise_error(ArgumentError, 'key must be of type OpenSSL::PKey::PKey or Hash with key parameters')
      end
    end

    context 'when an OpenSSL key for another algorithm is given' do
      let(:keypair) { test_pkey('rsa-2048-public.pem') }

      it 'raises an error' do
        expect { jwk }.to raise_error(JWT::JWKError, 'Cannot create JWK from a OpenSSL::PKey::RSA (only ML-DSA keys are supported)')
      end
    end

    context 'when a generic OpenSSL key for another algorithm is given' do
      let(:keypair) { OpenSSL::PKey.generate_key('ED25519') }

      it 'raises an error' do
        expect { JWT::JWK.new(keypair) }.to raise_error(JWT::JWKError, 'Cannot create JWK from a OpenSSL::PKey::PKey (only ML-DSA keys are supported)')
      end
    end

    context 'when the alg of the key is given as a parameter' do
      it 'creates an instance of the class' do
        expect(described_class.new(private_key, alg: alg)[:alg]).to eq(alg)
      end
    end

    context 'when the alg is only given as a parameter' do
      it 'creates an instance of the class' do
        jwk = described_class.new(example_jwk.reject { |k, _| k == 'alg' }, alg: alg)

        expect(jwk.export(include_private: true)).to eq(example_jwk.transform_keys(&:to_sym))
      end
    end

    context 'when the alg is a symbol' do
      it 'creates an instance of the class' do
        expect(described_class.new(example_jwk.merge('alg' => alg.to_sym))[:alg]).to eq(alg)
        expect(described_class.new(private_key, alg: alg.to_sym)[:alg]).to eq(alg)
      end
    end

    context 'when another alg is given as a parameter' do
      it 'raises an argument error' do
        expect { described_class.new(private_key, alg: 'ML-DSA-44') }.to raise_error(ArgumentError, 'cannot overwrite cryptographic key attributes')
      end
    end
  end

  describe 'JWT::JWK.new' do
    it 'creates an AKP JWK from an ML-DSA key' do
      expect(JWT::JWK.new(private_key)).to be_a(described_class)
      expect(JWT::JWK.new(public_key)).to be_a(described_class)
    end

    it 'creates an AKP JWK from a hash' do
      expect(JWT::JWK.new(example_jwk)).to be_a(described_class)
    end
  end

  describe '#keypair' do
    it 'returns the key' do
      expect(described_class.new(private_key).keypair).to equal(private_key)
    end
  end

  describe '#signing_key' do
    it 'returns the key for a private key' do
      expect(described_class.new(private_key).signing_key).to equal(private_key)
    end

    it 'returns nil for a public key' do
      expect(described_class.new(public_key).signing_key).to be_nil
    end
  end

  describe '#public_key' do
    it 'returns a key without the private part' do
      key = described_class.new(private_key).public_key

      expect(key.public_to_der).to eq(private_key.public_to_der)
      expect { key.private_to_der }.to raise_error(OpenSSL::PKey::PKeyError)
    end
  end

  describe '#verify_key' do
    it 'returns a key without the private part' do
      jwk = described_class.new(private_key)
      key = jwk.verify_key

      expect(key.public_to_der).to eq(private_key.public_to_der)
      expect { key.private_to_der }.to raise_error(OpenSSL::PKey::PKeyError)

      token = JWT.encode({ 'data' => 'test' }, jwk.signing_key, alg)
      expect(JWT.decode(token, key, true, algorithm: alg).first).to eq('data' => 'test')
      expect { JWT.encode({ 'data' => 'test' }, key, alg) }.to raise_error(JWT::EncodeError, 'The given key is not a private key')
    end

    it 'returns the public key for a public JWK' do
      jwk = described_class.new(public_key)

      expect(jwk.verify_key).to equal(public_key)
    end

    it 'works on frozen private and public JWKs' do
      frozen_private = described_class.new(private_key).freeze
      expect(frozen_private.verify_key.public_to_der).to eq(private_key.public_to_der)
      expect { frozen_private.verify_key.private_to_der }.to raise_error(OpenSSL::PKey::PKeyError)

      frozen_public = described_class.new(public_key).freeze
      expect(frozen_public.verify_key).to equal(public_key)
    end
  end

  describe '#export' do
    subject(:exported) { described_class.new(private_key).export(options) }

    let(:options) { {} }

    it 'returns the public parts of the key' do
      expect(exported).to include(kty: 'AKP', alg: alg)
      expect(exported.keys).to contain_exactly(:kty, :alg, :pub, :kid)
      expect(JWT::Base64.url_decode(exported[:pub]).bytesize).to eq(1952)
    end

    context 'when the private key is asked for' do
      let(:options) { { include_private: true } }

      it 'includes the seed' do
        expect(exported.keys).to contain_exactly(:kty, :alg, :pub, :priv, :kid)
        expect(JWT::Base64.url_decode(exported[:priv]).bytesize).to eq(32)
      end

      it 'does not include a private part for a public key' do
        expect(described_class.new(public_key).export(options)).not_to include(:priv)
      end
    end

    context 'when the private key does not have a seed' do
      let(:expanded_key) do
        private_key_info = OpenSSL::ASN1.decode(private_key.private_to_der)
        seed_and_expanded_key = OpenSSL::ASN1.decode(private_key_info.value.last.value)
        private_key_info.value.last.value = seed_and_expanded_key.value.last.to_der
        OpenSSL::PKey.read(private_key_info.to_der)
      end

      it 'still signs' do
        jwk = described_class.new(expanded_key)
        token = JWT.encode({ 'data' => 'test' }, jwk, alg)

        expect(jwk.private?).to eq(true)
        expect(jwk.export).to eq(described_class.new(public_key).export)
        expect(JWT.decode(token, public_key, true, algorithm: alg).first).to eq('data' => 'test')
      end

      it 'can be copied' do
        jwk = described_class.new(expanded_key)
        copy = JWT::JWK.new(jwk)

        expect(copy.private?).to eq(true)
        expect(copy.keypair).to equal(expanded_key)
        expect(copy.export).to eq(jwk.export)
        expect(JWT::JWK::Set.new.add(jwk).keys.first.private?).to eq(true)
      end

      it 'does not export the private key' do
        expect do
          described_class.new(expanded_key).export(include_private: true)
        end.to raise_error(JWT::JWKError, "The private key doesn't have a seed, so it can't be exported as a JWK")
      end
    end
  end

  describe '.import' do
    %w[ML-DSA-44 ML-DSA-65 ML-DSA-87].each do |example_alg|
      context "with the #{example_alg} example from RFC 9964" do
        let(:alg) { example_alg }

        it 'imports the private key' do
          jwk = described_class.import(example_jwk)

          expect(jwk.private?).to eq(true)
          expect(jwk.kid).to eq(example_jwk['kid'])
          expect(jwk.export(include_private: true)).to eq(example_jwk.transform_keys(&:to_sym))
          expect(described_class.new(jwk.keypair).export(include_private: true)).to include(pub: example_jwk['pub'], priv: example_jwk['priv'])
        end

        it 'has the thumbprint that the RFC uses as the kid' do
          jwk = described_class.import(public_example_jwk.reject { |k, _| k == 'kid' })

          expect(JWT::JWK::Thumbprint.new(jwk).generate).to eq(example_jwk['kid'])
        end
      end
    end

    it 'imports a public key' do
      jwk = described_class.import(public_example_jwk)

      expect(jwk.private?).to eq(false)
      expect(jwk.signing_key).to be_nil
      expect(jwk.export(include_private: true)).to eq(public_example_jwk.transform_keys(&:to_sym))
    end

    it 'signs and verifies' do
      token = JWT.encode({ 'data' => 'test' }, described_class.import(example_jwk), alg)

      expect(JWT.decode(token, described_class.import(public_example_jwk), true, algorithm: alg).first).to eq('data' => 'test')
    end

    it 'round trips a generated key' do
      generated = OpenSSL::PKey.generate_key(alg)
      imported = described_class.import(described_class.new(generated).export(include_private: true))

      expect(imported.keypair.private_to_der).to eq(generated.private_to_der)
    end

    it 'imports another AKP JWK' do
      jwk = described_class.import(example_jwk)

      expect(described_class.new(jwk).export(include_private: true)).to eq(jwk.export(include_private: true))
      expect(described_class.new(described_class.new(public_key)).private?).to eq(false)
    end

    it 'generates a kid when there is none' do
      jwk = described_class.import(public_example_jwk.reject { |k, _| k == 'kid' })

      expect(jwk.kid).to eq(OpenSSL::Digest::SHA256.hexdigest(jwk.keypair.public_to_der))
    end

    it 'accepts symbol keys' do
      expect(described_class.import(example_jwk.transform_keys(&:to_sym)).private?).to eq(true)
    end

    context 'when the kty is wrong' do
      it 'raises an error' do
        expect { described_class.import(example_jwk.merge('kty' => 'EC')) }.to raise_error(JWT::JWKError, "Incorrect 'kty' value: EC, expected AKP")
      end
    end

    context 'when alg is missing' do
      it 'raises an error that a JWKS can skip', :without_ml_dsa do
        expect { described_class.import(example_jwk.reject { |k, _| k == 'alg' }) }.to raise_error(JWT::UnsupportedKeyType, "The AKP key doesn't have an 'alg'")
        expect { described_class.import(example_jwk.merge('alg' => nil)) }.to raise_error(JWT::UnsupportedKeyType, "The AKP key doesn't have an 'alg'")
      end
    end

    context 'when pub is missing' do
      it 'raises an error' do
        expect { described_class.import(example_jwk.reject { |k, _| k == 'pub' }) }.to raise_error(JWT::JWKError, 'Key format is invalid for AKP')
      end
    end

    context 'when the alg is not supported' do
      it 'raises an error', :without_ml_dsa do
        expect { described_class.import(example_jwk.merge('alg' => 'SLH-DSA-SHA2-128s')) }.to raise_error(JWT::UnsupportedKeyType, "Unsupported AKP algorithm 'SLH-DSA-SHA2-128s'")
      end
    end

    context 'when pub or priv is not a String' do
      it 'raises an error' do
        expect { described_class.import(example_jwk.merge('pub' => 123)) }.to raise_error(JWT::JWKError, "The 'pub' value of the JWK must be a String")
        expect { described_class.import(example_jwk.merge('priv' => 123)) }.to raise_error(JWT::JWKError, "The 'priv' value of the JWK must be a String")
      end
    end

    context 'when pub or priv is not base64url' do
      it 'raises an error' do
        expect { described_class.import(example_jwk.merge('pub' => '!!!')) }.to raise_error(JWT::JWKError, "The 'pub' value of the JWK is not valid base64url")
        expect { described_class.import(example_jwk.merge('priv' => '!!!')) }.to raise_error(JWT::JWKError, "The 'priv' value of the JWK is not valid base64url")
      end
    end

    context 'when pub has the wrong size for the alg' do
      it 'raises an error' do
        expect { described_class.import(example_jwk.merge('alg' => 'ML-DSA-87')) }.to raise_error(JWT::JWKError, 'Invalid public key size for ML-DSA-87')
      end
    end

    context 'when priv is null' do
      it 'raises an error' do
        expect { described_class.import(example_jwk.merge('priv' => nil)) }.to raise_error(JWT::JWKError, "The 'priv' value of the JWK must be a String")
      end
    end

    context 'when priv is not a 32 byte seed' do
      it 'raises an error' do
        expanded_key = JWT::Base64.url_encode(private_key.private_to_der)

        expect { described_class.import(example_jwk.merge('priv' => expanded_key)) }.to raise_error(JWT::JWKError, 'Invalid private key size for ML-DSA-65')
        expect { described_class.import(example_jwk.merge('priv' => '')) }.to raise_error(JWT::JWKError, 'Invalid private key size for ML-DSA-65')
      end
    end

    context 'when pub and priv do not match' do
      it 'raises an error' do
        other_pub = described_class.new(private_key).export[:pub]

        expect { described_class.import(example_jwk.merge('pub' => other_pub)) }.to raise_error(JWT::JWKError, "The 'pub' and 'priv' values of the JWK do not match")
      end
    end

    context 'when OpenSSL does not have ML-DSA', :without_ml_dsa do
      before { allow(JWT::JWA::MlDsa).to receive(:supported?).and_return(false) }

      it 'raises an error that a JWKS can skip' do
        expect { described_class.import(public_example_jwk) }.to raise_error(JWT::UnsupportedKeyType, 'ML-DSA-65 requires OpenSSL 3.5 or later')
        expect(JWT::JWK::Set.new(keys: [public_example_jwk]).keys).to be_empty
      end
    end

    context 'when OpenSSL cannot create the key' do
      it 'raises an error' do
        allow(OpenSSL::PKey).to receive(:read).and_raise(OpenSSL::PKey::PKeyError, 'provider failure')

        expect { described_class.import(public_example_jwk) }.to raise_error(JWT::JWKError, 'Invalid ML-DSA-65 key: provider failure')
        expect { described_class.import(example_jwk) }.to raise_error(JWT::JWKError, 'Invalid ML-DSA-65 key: provider failure')
        expect { JWT::JWK::Set.new(keys: [public_example_jwk]) }.to raise_error(JWT::JWKError, 'Invalid ML-DSA-65 key: provider failure')
      end
    end
  end

  describe '#[]=' do
    it 'does not let the key attributes be overwritten' do
      jwk = described_class.new(private_key)

      expect { jwk[:alg] = 'ML-DSA-44' }.to raise_error(ArgumentError, 'cannot overwrite cryptographic key attributes')
      %i[kty alg pub priv].each do |param|
        expect { jwk[param] = 'abc' }.to raise_error(ArgumentError, 'cannot overwrite cryptographic key attributes')
      end
    end

    it 'sets other parameters' do
      jwk = described_class.new(private_key)
      jwk[:use] = 'sig'

      expect(jwk.export).to include(use: 'sig')
    end
  end

  describe '#key_digest' do
    it 'is the same for the private and the public key' do
      expect(described_class.new(private_key).key_digest).to eq(described_class.new(public_key).key_digest)
    end

    it 'differs between keys' do
      expect(described_class.new(private_key).key_digest).not_to eq(described_class.import(example_jwk).key_digest)
    end
  end

  describe '#==' do
    it 'treats different AKP keys with the same kid as unequal' do
      jwk1 = described_class.new(private_key, kid: 'same-kid')
      jwk2 = described_class.import(example_jwk.merge('kid' => 'same-kid'))

      expect(jwk1 == jwk2).to eq(false)
      expect(jwk1 <=> jwk2).not_to eq(0)
    end

    it 'treats a private AKP key and its public counterpart with the same kid as equal' do
      jwk1 = described_class.new(private_key, kid: 'same-kid')
      jwk2 = described_class.new(public_key, kid: 'same-kid')

      expect(jwk1 == jwk2).to eq(true)
      expect(jwk1.hash).to eq(jwk2.hash)
      expect(jwk1 <=> jwk2).to eq(0)
    end
  end

  describe 'JWT::JWK::Set' do
    it 'finds the key by kid' do
      jwk = described_class.new(private_key)
      token = JWT.encode({ 'data' => 'test' }, jwk, alg, kid: jwk.kid)
      jwks = JWT::JWK::Set.new([JWT::JWK.new(test_pkey('rsa-2048-public.pem')), jwk]).export

      expect(JWT.decode(token, nil, true, algorithms: [alg], jwks: jwks).first).to eq('data' => 'test')
    end

    it 'skips AKP keys for other algorithms' do
      jwks = JWT::JWK::Set.new(keys: [example_jwk.merge('alg' => 'SLH-DSA-SHA2-128s'), public_example_jwk])

      expect(jwks.keys.map { |k| k[:alg] }).to eq([alg])
    end

    it 'skips AKP keys for other algorithms when OpenSSL does not have ML-DSA', :without_ml_dsa do
      allow(JWT::JWA::MlDsa).to receive(:supported?).and_return(false)

      expect(JWT::JWK::Set.new(keys: [example_jwk.merge('alg' => 'SLH-DSA-SHA2-128s')]).keys).to be_empty
    end

    it 'skips AKP keys without an alg', :without_ml_dsa do
      rsa_jwk = JWT::JWK.new(test_pkey('rsa-2048-private.pem'))
      token = JWT.encode({ 'data' => 'test' }, rsa_jwk.signing_key, 'RS256', kid: rsa_jwk.kid)
      jwks = { keys: [public_example_jwk.reject { |k, _| k == 'alg' }, rsa_jwk.export] }

      expect(JWT::JWK::Set.new(jwks).keys).to eq([rsa_jwk])
      expect(JWT.decode(token, nil, true, algorithms: ['RS256'], jwks: jwks).first).to eq('data' => 'test')
    end

    it 'does not verify a token with the key for another parameter set' do
      jwk = described_class.new(test_ml_dsa_key('ML-DSA-44'))
      token = JWT.encode({ 'data' => 'test' }, private_key, alg, kid: jwk.kid)

      expect do
        JWT.decode(token, nil, true, algorithms: [alg], jwks: JWT::JWK::Set.new(jwk).export)
      end.to raise_error(JWT::IncorrectAlgorithm, 'payload algorithm is ML-DSA-65 but ML-DSA-44 verification key was provided')
    end

    it 'does not skip malformed ML-DSA keys' do
      expect { JWT::JWK::Set.new(keys: [example_jwk.merge('pub' => 'abc')]) }.to raise_error(JWT::JWKError, 'Invalid public key size for ML-DSA-65')
    end
  end
end
