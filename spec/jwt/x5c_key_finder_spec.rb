# frozen_string_literal: true

RSpec.describe JWT::X5cKeyFinder do
  let(:root_key) { test_pkey('rsa-2048-private.pem') }
  let(:root_dn) { OpenSSL::X509::Name.parse('/DC=org/DC=fake-ca/CN=Fake CA') }
  let(:root_certificate) { generate_root_cert(root_dn, root_key) }
  let(:leaf_key) { generate_key }
  let(:leaf_dn) { OpenSSL::X509::Name.parse('/DC=org/DC=fake/CN=Fake') }
  let(:leaf_serial) { 2 }
  let(:leaf_not_after) { Time.now + 3600 }
  let(:leaf_signing_key) { root_key }
  let(:leaf_certificate) do
    cert = generate_cert(
      leaf_dn,
      leaf_key.public_key,
      leaf_serial,
      issuer: root_certificate,
      not_after: leaf_not_after
    )
    ef = OpenSSL::X509::ExtensionFactory.new
    ef.config = OpenSSL::Config.parse(leaf_cdp)
    ef.subject_certificate = cert
    cert.add_extension(ef.create_extension('crlDistributionPoints', '@crlDistPts'))
    cert.sign(leaf_signing_key, 'sha256')
    cert
  end
  let(:leaf_cdp) { <<-_CNF_ }
    [crlDistPts]
    URI.1 = http://www.example.com/crl
  _CNF_

  let(:crl) { issue_crl([], issuer: root_certificate, issuer_key: root_key) }

  let(:x5c_header) { [Base64.strict_encode64(leaf_certificate.to_der)] }
  subject(:keyfinder) { described_class.new([root_certificate], [crl]).from(x5c_header) }

  it 'returns the public key from a certificate that is signed by trusted roots and not revoked' do
    expect(keyfinder).to be_a(OpenSSL::PKey::RSA)
    expect(keyfinder.public_key.to_der).to eq(leaf_certificate.public_key.to_der)
  end

  context 'already parsed certificates' do
    let(:x5c_header) { [leaf_certificate] }

    it 'returns the public key from a certificate that is signed by trusted roots and not revoked' do
      expect(keyfinder).to be_a(OpenSSL::PKey::RSA)
      expect(keyfinder.public_key.to_der).to eq(leaf_certificate.public_key.to_der)
    end
  end

  context '::JWT.decode' do
    let(:token_payload) { { 'data' => 'something' } }
    let(:encoded_token) { JWT.encode(token_payload, leaf_key, 'RS256', { 'x5c' => x5c_header }) }
    let(:decoded_payload) do
      JWT.decode(encoded_token, nil, true, algorithms: ['RS256'], x5c: { root_certificates: [root_certificate], crls: [crl] }).first
    end

    it 'returns the encoded payload after successful certificate path verification' do
      expect(decoded_payload).to eq(token_payload)
    end
  end

  context 'certificate' do
    context 'expired' do
      let(:leaf_not_after) { Time.now - 3600 }

      it 'raises an error' do
        error = 'Certificate verification failed: certificate has expired. Certificate subject: /DC=org/DC=fake/CN=Fake.'
        expect { keyfinder }.to raise_error(JWT::VerificationError, error)
      end
    end

    context 'signature could not be verified with the given trusted roots' do
      let(:leaf_signing_key) { generate_key }

      it 'raises an error' do
        error = 'Certificate verification failed: certificate signature failure. Certificate subject: /DC=org/DC=fake/CN=Fake.'
        expect { keyfinder }.to raise_error(JWT::VerificationError, error)
      end
    end

    context 'could not be chained to a trusted root certificate' do
      context 'given an array' do
        subject(:keyfinder) { described_class.new([], [crl]).from(x5c_header) }

        it 'raises a verification error' do
          error = 'Certificate verification failed: unable to get local issuer certificate. Certificate subject: /DC=org/DC=fake/CN=Fake.'
          expect { keyfinder }.to raise_error(JWT::VerificationError, error)
        end
      end

      context 'given nil' do
        subject(:keyfinder) { described_class.new(nil, [crl]).from(x5c_header) }

        it 'raises a decode error' do
          error = 'Root certificates must be specified'
          expect { keyfinder }.to raise_error(ArgumentError, error)
        end
      end
    end

    context 'revoked' do
      let(:revocation) { [leaf_serial, Time.now - 60, 1] }
      let(:crl) { issue_crl([revocation], issuer: root_certificate, issuer_key: root_key) }

      it 'raises an error' do
        error = 'Certificate verification failed: certificate revoked. Certificate subject: /DC=org/DC=fake/CN=Fake.'
        expect { keyfinder }.to raise_error(JWT::VerificationError, error)
      end
    end

    context 'keyUsage extension' do
      def cert_with_key_usage(key_usage)
        cert = generate_cert(leaf_dn, leaf_key.public_key, leaf_serial, issuer: root_certificate, not_after: leaf_not_after)
        ef = OpenSSL::X509::ExtensionFactory.new
        ef.config = OpenSSL::Config.parse(leaf_cdp)
        ef.subject_certificate = cert
        ef.issuer_certificate = root_certificate
        cert.add_extension(ef.create_extension('crlDistributionPoints', '@crlDistPts'))
        cert.add_extension(ef.create_extension('keyUsage', key_usage))
        cert.sign(leaf_signing_key, 'sha256')
        cert
      end

      %w[digitalSignature nonRepudiation].each do |usage|
        it "accepts a leaf certificate with keyUsage #{usage}" do
          cert = cert_with_key_usage("critical, #{usage}")
          key = described_class.new([root_certificate], [crl]).from([Base64.strict_encode64(cert.to_der)])

          expect(key.public_key.to_der).to eq(cert.public_key.to_der)
        end
      end

      ['critical, keyEncipherment', 'critical, keyCertSign, cRLSign', 'dataEncipherment', 'keyAgreement, decipherOnly'].each do |usage|
        it "rejects a leaf certificate with keyUsage #{usage}" do
          cert = cert_with_key_usage(usage)

          expect do
            described_class.new([root_certificate], [crl]).from([Base64.strict_encode64(cert.to_der)])
          end.to raise_error(JWT::VerificationError, 'Certificate key usage does not permit digital signatures')
        end
      end
    end
  end

  context 'CRL' do
    context 'expired' do
      let(:next_up) { Time.now - 60 }
      let(:crl) { issue_crl([], next_up: next_up, issuer: root_certificate, issuer_key: root_key) }

      it 'raises an error' do
        error = 'Certificate verification failed: CRL has expired. Certificate subject: /DC=org/DC=fake/CN=Fake.'
        expect { keyfinder }.to raise_error(JWT::VerificationError, error)
      end
    end

    context 'signature could not be verified with the given trusted roots' do
      let(:crl) { issue_crl([], issuer: root_certificate, issuer_key: generate_key) }

      it 'raises an error' do
        error = 'Certificate verification failed: CRL signature failure. Certificate subject: /DC=org/DC=fake/CN=Fake.'
        expect { keyfinder }.to raise_error(JWT::VerificationError, error)
      end
    end

    context 'not given' do
      subject(:keyfinder) { described_class.new([root_certificate], nil).from(x5c_header) }

      it 'raises an error' do
        error = 'Certificate verification failed: unable to get certificate CRL. Certificate subject: /DC=org/DC=fake/CN=Fake.'
        expect { keyfinder }.to raise_error(JWT::VerificationError, error)
      end
    end
  end

  context 'when the x5c header parameter is malformed' do
    [
      ['a non-array string', 'not-an-array'],
      ['an integer', 123],
      ['nil', nil],
      ['a hash', {}],
      ['an empty array', []],
      ['an array of non-string/non-certificate values', [123]],
      ['an array of valid base64 that is not a certificate', [Base64.strict_encode64('this is not a certificate')]]
    ].each do |desc, bad_x5c|
      it "raises JWT::MalformedTokenError for #{desc} rather than a raw exception" do
        expect { described_class.new([root_certificate], [crl]).from(bad_x5c) }.to raise_error(JWT::MalformedTokenError)
      end
    end

    it 'raises JWT::MalformedTokenError for a valid certificate mixed with a non-string' do
      expect { described_class.new([root_certificate], [crl]).from([leaf_certificate, 123]) }.to raise_error(JWT::MalformedTokenError)
    end

    it 'raises JWT::MalformedTokenError when the chain exceeds MAX_CHAIN_LENGTH before decoding certificates' do
      finder = described_class.new([root_certificate], [crl])
      oversized_chain = Array.new(described_class::MAX_CHAIN_LENGTH + 1, 'not-even-base64!!!')
      expect(OpenSSL::X509::Certificate).not_to receive(:new)

      expect do
        finder.from(oversized_chain)
      end.to raise_error(JWT::MalformedTokenError, "x5c header contains too many certificates (maximum #{described_class::MAX_CHAIN_LENGTH})")
    end

    it 'surfaces as JWT::MalformedTokenError through JWT.decode with the x5c option' do
      encoded_token = JWT.encode({ 'data' => 'something' }, leaf_key, 'RS256', { 'x5c' => 'not-an-array' })
      expect do
        JWT.decode(encoded_token, nil, true, algorithms: ['RS256'], x5c: { root_certificates: [root_certificate], crls: [crl] })
      end.to raise_error(JWT::MalformedTokenError)
    end
  end

  private

  def generate_key
    OpenSSL::PKey::RSA.new(2048)
  end

  def generate_root_cert(root_dn, root_key)
    cert = generate_cert(root_dn, root_key, 1)
    ef = OpenSSL::X509::ExtensionFactory.new
    cert.add_extension(ef.create_extension('basicConstraints', 'CA:TRUE', true))
    cert.sign(root_key, 'sha256')
    cert
  end

  def generate_cert(subject, key, serial, issuer: nil, not_after: nil)
    cert = OpenSSL::X509::Certificate.new
    issuer ||= cert
    cert.version = 2
    cert.serial = serial
    cert.subject = subject
    cert.issuer = issuer.subject
    cert.public_key = key
    now = Time.now
    cert.not_before = now - 3600
    cert.not_after = not_after || (now + 3600)
    cert
  end

  def issue_crl(revocations, issuer:, issuer_key:, next_up: nil)
    crl = OpenSSL::X509::CRL.new
    crl.issuer = issuer.subject
    crl.version = 1
    now = Time.now
    crl.last_update = now - 3600
    crl.next_update = next_up || (now + 3600)

    revocations.each do |rserial, time, reason_code|
      revoked = build_revoked(rserial, time, reason_code)
      crl.add_revoked(revoked)
    end

    crlnum = OpenSSL::ASN1::Integer(1)
    crl.add_extension(OpenSSL::X509::Extension.new('crlNumber', crlnum))

    crl.sign(issuer_key, 'sha256')
    crl
  end

  def build_revoked(rserial, time, reason_code)
    revoked = OpenSSL::X509::Revoked.new
    revoked.serial = rserial
    revoked.time = time
    enum = OpenSSL::ASN1::Enumerated(reason_code)
    ext = OpenSSL::X509::Extension.new('CRLReason', enum)
    revoked.add_extension(ext)
    revoked
  end
end
