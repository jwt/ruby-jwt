# frozen_string_literal: true

RSpec.describe JWT do
  describe 'JWT.configure' do
    it 'yields the configuration' do
      expect { |b| described_class.configure(&b) }.to yield_with_args(described_class.configuration)
    end

    it 'allows configuration to be changed via the block' do
      expect(described_class.configuration.decode.verify_expiration).to eq(true)

      described_class.configure do |config|
        config.decode.verify_expiration = false
      end

      expect(described_class.configuration.decode.verify_expiration).to eq(false)
    end
  end

  describe 'JWT.configuration.rsa_min_key_bits' do
    it 'defaults to 2048' do
      expect(described_class.configuration.rsa_min_key_bits).to eq(2048)
    end

    it 'can be changed' do
      described_class.configuration.rsa_min_key_bits = 2047

      expect(described_class.configuration.rsa_min_key_bits).to eq(2047)
    end

    ['2047', nil, 0, -1, 2047.0].each do |value|
      it "raises an ArgumentError for #{value.inspect}" do
        expect do
          described_class.configuration.rsa_min_key_bits = value
        end.to raise_error(ArgumentError, "Invalid rsa_min_key_bits value #{value.inspect}. Expected a positive Integer")
      end
    end
  end

  describe 'JWT.configuration.decode.to_h' do
    it 'does not include the global-only enforce_hmac_key_length setting' do
      described_class.configuration.decode.enforce_hmac_key_length = true

      expect(described_class.configuration.decode.to_h).not_to have_key(:enforce_hmac_key_length)
    end
  end
end
