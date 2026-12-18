# frozen_string_literal: true

RSpec.describe JWT::JWA::Hmac do
  let(:instance) { described_class.new('HS256', OpenSSL::Digest::SHA256) }
  let(:valid_signature) { [60, 56, 87, 72, 185, 194, 150, 13, 18, 148, 76, 245, 94, 91, 201, 64, 111, 91, 167, 156, 43, 148, 41, 113, 168, 156, 137, 12, 11, 31, 58, 97].pack('C*') }
  let(:hmac_secret) { 'secret_key' }

  describe '#sign' do
    subject { instance.sign(data: 'test', signing_key: hmac_secret) }

    context 'when signing with a key' do
      it { is_expected.to eq(valid_signature) }
    end

    # GHSA-c32j-vqhx-rx3x: empty/nil keys must be rejected before reaching OpenSSL,
    # so a forged token signed with "" cannot verify.
    context 'when nil hmac_secret is passed' do
      let(:hmac_secret) { nil }

      it 'raises JWT::EncodeError' do
        expect { subject }.to raise_error(JWT::EncodeError, 'HMAC key expected to be a String')
      end

      it 'does not call OpenSSL::HMAC.digest' do
        expect(OpenSSL::HMAC).not_to receive(:digest)
        expect { subject }.to raise_error(JWT::EncodeError)
      end
    end

    context 'when a PEM encoded public key is passed as hmac_secret' do
      let(:hmac_secret) { test_pkey('rsa-2048-private.pem').public_key.to_pem }

      it 'raises JWT::EncodeError' do
        expect { subject }.to raise_error(JWT::EncodeError, 'HMAC key cannot be a public key or certificate')
      end
    end

    context 'when blank hmac_secret is passed' do
      let(:hmac_secret) { '' }

      it 'raises JWT::EncodeError' do
        expect { subject }.to raise_error(JWT::EncodeError, 'HMAC key cannot be empty')
      end

      it 'does not call OpenSSL::HMAC.digest' do
        expect(OpenSSL::HMAC).not_to receive(:digest)
        expect { subject }.to raise_error(JWT::EncodeError)
      end
    end

    context 'when hmac_secret is passed' do
      let(:hmac_secret) { 'test' }
      context 'when OpenSSL 3.0 raises a malloc failure' do
        before do
          allow(OpenSSL::HMAC).to receive(:digest).and_raise(OpenSSL::HMACError.new('EVP_PKEY_new_mac_key: malloc failure'))
        end

        it 'raises the original error' do
          expect { subject }.to raise_error(OpenSSL::HMACError, 'EVP_PKEY_new_mac_key: malloc failure')
        end
      end

      context 'when OpenSSL raises any other error' do
        before do
          allow(OpenSSL::HMAC).to receive(:digest).and_raise(OpenSSL::HMACError.new('Another Random Error'))
        end

        it 'raises the original error' do
          expect { subject }.to raise_error(OpenSSL::HMACError, 'Another Random Error')
        end
      end

      context 'when other versions of openssl do not raise an exception' do
        let(:response) { Base64.decode64("iM0hCLU0fZc885zfkFPX3UJwSHbYyam9ji0WglnT3fc=\n") }
        before do
          allow(OpenSSL::HMAC).to receive(:digest).and_return(response)
        end

        it { is_expected.to eql(response) }
      end
    end

    context 'when enforce_hmac_key_length is enabled' do
      before do
        JWT.configuration.decode.enforce_hmac_key_length = true
      end

      after do
        JWT.configuration.decode.enforce_hmac_key_length = false
      end

      context 'when key shorter than algorithm minimum' do
        let(:hmac_secret) { 'short' }

        it 'raises error' do
          expect { subject }.to raise_error(JWT::EncodeError, 'HMAC key must be at least 32 bytes for HS256 algorithm')
        end
      end

      context 'when key meets minimum length' do
        let(:hmac_secret) { 'a' * 32 }

        it 'does not raise error' do
          expect { subject }.not_to raise_error
        end
      end

      context 'when a custom algorithm has no listed minimum length' do
        let(:instance) { described_class.new('HS1', OpenSSL::Digest::SHA1) }
        let(:hmac_secret) { 'short' }

        it 'uses the length of the hash output as the minimum' do
          expect { subject }.to raise_error(JWT::EncodeError, 'HMAC key must be at least 20 bytes for HS1 algorithm')
        end
      end
    end

    context 'when deprecation warnings are printed' do
      before { JWT.configuration.deprecation_warnings = :warn }

      context 'when key shorter than algorithm minimum' do
        it 'prints a deprecation warning' do
          expect { subject }.to output(/\[DEPRECATION WARNING\] HMAC keys shorter than 32 bytes for HS256 are deprecated/).to_stderr
        end
      end

      context 'when key meets minimum length' do
        let(:hmac_secret) { 'a' * 32 }

        it 'prints no warning' do
          expect { subject }.not_to output.to_stderr
        end
      end

      context 'when a custom algorithm gets a key shorter than its hash output' do
        let(:instance) { described_class.new('HS1', OpenSSL::Digest::SHA1) }
        let(:hmac_secret) { 'short' }

        it 'prints a deprecation warning' do
          expect { subject }.to output(/\[DEPRECATION WARNING\] HMAC keys shorter than 20 bytes for HS1 are deprecated/).to_stderr
        end
      end

      context 'when enforce_hmac_key_length rejects the key' do
        before { JWT.configuration.decode.enforce_hmac_key_length = true }

        it 'prints no warning' do
          expect { expect { subject }.to raise_error(JWT::EncodeError) }.not_to output.to_stderr
        end
      end
    end
  end

  describe '#verify' do
    subject { instance.verify(data: 'test', signature: signature, verification_key: hmac_secret) }

    context 'when signature is valid' do
      let(:signature) { valid_signature }

      it { is_expected.to be(true) }
    end

    context 'when signature is invalid' do
      let(:signature) { [60, 56, 87, 72, 185, 194].pack('C*') }

      it { is_expected.to be(false) }
    end

    context 'when verification_key is not a String' do
      let(:signature) { valid_signature }
      let(:hmac_secret) { 123 }

      it 'raises error' do
        expect { subject }.to raise_error(JWT::VerificationKeyError, 'HMAC key expected to be a String')
      end
    end

    # GHSA-c32j-vqhx-rx3x
    context 'when verification_key is nil' do
      let(:signature) { valid_signature }
      let(:hmac_secret) { nil }

      it 'raises error and does not call OpenSSL::HMAC.digest' do
        expect(OpenSSL::HMAC).not_to receive(:digest)
        expect { subject }.to raise_error(JWT::VerificationKeyError, 'HMAC key expected to be a String')
      end
    end

    context 'when verification_key is empty' do
      let(:signature) { valid_signature }
      let(:hmac_secret) { '' }

      it 'raises error and does not call OpenSSL::HMAC.digest' do
        expect(OpenSSL::HMAC).not_to receive(:digest)
        expect { subject }.to raise_error(JWT::VerificationKeyError, 'HMAC key cannot be empty')
      end
    end

    context 'when verification_key is a public key or certificate' do
      let(:signature) { valid_signature }

      {
        'an RSA public key in PEM' => -> { test_pkey('rsa-2048-private.pem').public_key.to_pem },
        'an EC public key in PEM' => -> { test_pkey('ec256-public.pem').to_pem },
        'a PKCS#1 RSA public key in PEM' => -> { "-----BEGIN RSA PUBLIC KEY-----\nMIIBCgKCAQEA\n-----END RSA PUBLIC KEY-----\n" },
        'a PEM public key with leading whitespace' => -> { "\n  #{test_pkey('rsa-2048-private.pem').public_key.to_pem}" },
        'an X.509 certificate in PEM' => -> { "-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIU\n-----END CERTIFICATE-----\n" },
        'an RFC 4716 SSH public key' => -> { "---- BEGIN SSH2 PUBLIC KEY ----\nAAAAB3NzaC1yc2EAAAADAQAB\n---- END SSH2 PUBLIC KEY ----\n" },
        'an OpenSSH RSA public key' => -> { 'ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC7 user@host' },
        'an OpenSSH Ed25519 public key' => -> { 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGb9 user@host' },
        'an OpenSSH ECDSA public key' => -> { 'ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAA user@host' },
        'an OpenSSH security key' => -> { 'sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29t user@host' },
        'an OpenSSH certificate' => -> { 'ssh-ed25519-cert-v01@openssh.com AAAAIHNzaC1lZDI1NTE5LWNlcnQ user@host' },
        'an authorized_keys line with options' => -> { 'from="10.0.0.1",no-pty ssh-rsa AAAAB3NzaC1yc2EAAAADAQAB user@host' },
        'an RSA public key in DER' => -> { test_pkey('rsa-2048-private.pem').public_key.to_der },
        'an EC public key in DER' => -> { test_pkey('ec256-public.pem').to_der },
        'a bannerless base64 RSA public key' => -> { ::Base64.strict_encode64(test_pkey('rsa-2048-private.pem').public_key.to_der) },
        'an X.509 certificate in DER' => lambda {
          key = test_pkey('rsa-2048-private.pem')
          cert = OpenSSL::X509::Certificate.new
          cert.version = 2
          cert.serial = 1
          cert.subject = cert.issuer = OpenSSL::X509::Name.parse('/CN=test')
          cert.public_key = key.public_key
          cert.not_before = Time.now
          cert.not_after = Time.now + 3600
          cert.sign(key, OpenSSL::Digest.new('SHA256'))
          cert.to_der
        },
        'a public RSA JWK' => -> { ::JSON.generate(JWT::JWK.new(test_pkey('rsa-2048-private.pem').public_key).export) },
        'an oct JWK wrapping DER public key bytes' => lambda {
          der = test_pkey('rsa-2048-private.pem').public_key.to_der
          ::JSON.generate('kty' => 'oct', 'k' => ::Base64.urlsafe_encode64(der, padding: false))
        }
      }.each do |description, key|
        context "when it is #{description}" do
          let(:hmac_secret) { instance_exec(&key) }

          it 'raises error and does not call OpenSSL::HMAC.digest' do
            expect(OpenSSL::HMAC).not_to receive(:digest)
            expect { subject }.to raise_error(JWT::VerificationKeyError, 'HMAC key cannot be a public key or certificate')
          end
        end
      end
    end

    context 'when verification_key is not public key material' do
      let(:signature) { OpenSSL::HMAC.digest(OpenSSL::Digest.new('SHA256'), hmac_secret, 'test') }

      {
        'a secret starting with ssh-' => -> { 'ssh-shared-secret' },
        'a secret starting with sk-' => -> { 'sk-live-0123456789abcdef' },
        'an OpenSSH key type without key data' => -> { 'ssh-rsa' },
        'dashes that are not a PEM banner' => -> { '-----not-a-pem-banner-----' },
        'an RSA private key in PEM' => -> { test_pkey('rsa-2048-private.pem').to_pem },
        'an RSA private key in DER' => -> { test_pkey('rsa-2048-private.pem').to_der },
        'a JSON secret without a public kty' => -> { '{"kty":"oct","k":"c2VjcmV0"}' },
        'an OpenSSH private key' => -> { "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----\n" },
        'a secret that is not valid UTF-8' => -> { "\xFF\xFEnot utf-8".dup.force_encoding('UTF-8') }
      }.each do |description, key|
        context "when it is #{description}" do
          let(:hmac_secret) { instance_exec(&key) }

          it { is_expected.to be(true) }
        end
      end
    end

    context 'when enforce_hmac_key_length is enabled' do
      before do
        JWT.configuration.decode.enforce_hmac_key_length = true
      end

      after do
        JWT.configuration.decode.enforce_hmac_key_length = false
      end

      let(:signature) { valid_signature }

      context 'when key shorter than algorithm minimum' do
        let(:hmac_secret) { 'short' }

        it 'raises error' do
          expect { subject }.to raise_error(JWT::VerificationKeyError, 'HMAC key must be at least 32 bytes for HS256 algorithm')
        end
      end

      context 'when key meets minimum length' do
        let(:hmac_secret) { 'a' * 32 }

        it 'does not raise error' do
          expect { subject }.not_to raise_error
        end
      end
    end

    context 'when deprecation warnings are printed' do
      before { JWT.configuration.deprecation_warnings = :warn }

      let(:signature) { valid_signature }

      context 'when key shorter than algorithm minimum' do
        it 'verifies the signature and prints a deprecation warning' do
          expect { expect(subject).to be(true) }.to output(/\[DEPRECATION WARNING\] HMAC keys shorter than 32 bytes for HS256 are deprecated/).to_stderr
        end
      end

      context 'when key shorter than algorithm minimum and the signature does not match' do
        let(:signature) { [60, 56, 87, 72, 185, 194].pack('C*') }

        it 'prints no warning' do
          expect { expect(subject).to be(false) }.not_to output.to_stderr
        end
      end

      context 'when key meets minimum length' do
        let(:hmac_secret) { 'a' * 32 }

        it 'prints no warning' do
          expect { subject }.not_to output.to_stderr
        end
      end
    end
  end
end
