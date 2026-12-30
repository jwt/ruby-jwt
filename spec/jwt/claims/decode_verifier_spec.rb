# frozen_string_literal: true

RSpec.describe JWT::Claims::DecodeVerifier do
  describe '.verify!' do
    let(:payload) { { 'exp' => Time.now.to_i + 60, 'nbf' => Time.now.to_i - 60 } }

    def verify!(leeway)
      described_class.verify!(payload, verify_expiration: true, verify_not_before: true, leeway: leeway)
    end

    [nil, 0, 0.0].each do |leeway|
      it "reuses the exp and nbf verifiers when the leeway is #{leeway.inspect}" do
        verify!(nil)

        expect(JWT::Claims::Expiration).not_to receive(:new)
        expect(JWT::Claims::NotBefore).not_to receive(:new)
        verify!(leeway)
      end
    end

    it 'applies a leeway given after a call without one' do
      payload['exp'] = Time.now.to_i - 10

      expect { verify!(0) }.to raise_error(JWT::ExpiredSignature)
      expect { verify!(30) }.not_to raise_error
      expect { verify!(0) }.to raise_error(JWT::ExpiredSignature)
    end
  end
end
