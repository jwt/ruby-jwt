# frozen_string_literal: true

RSpec.describe JWT::JWA do
  describe '.resolve_and_sort' do
    let(:subject) { described_class.resolve_and_sort(algorithms: algorithms, preferred_algorithm: preferred_algorithm).map(&:alg) }

    context 'when algorithms have the preferred last' do
      let(:algorithms) { %w[HS256 HS512 RS512] }
      let(:preferred_algorithm) { 'RS512' }

      it 'places the preferred algorithm first' do
        is_expected.to eq(%w[RS512 HS256 HS512])
      end
    end

    context 'when algorithms have the preferred in the middle' do
      let(:algorithms) { %w[HS512 HS256 RS512] }
      let(:preferred_algorithm) { 'HS256' }

      it 'places the preferred algorithm first' do
        is_expected.to eq(%w[HS256 HS512 RS512])
      end
    end

    context 'when a single algorithm string is provided' do
      let(:algorithms) { 'HS256' }
      let(:preferred_algorithm) { 'RS512' }

      it 'resolves the single algorithm' do
        is_expected.to eq(%w[HS256])
      end
    end

    context 'when a single-element array is provided' do
      let(:algorithms) { ['HS256'] }
      let(:preferred_algorithm) { 'RS512' }

      it 'resolves the single algorithm' do
        is_expected.to eq(%w[HS256])
      end
    end

    context 'when algorithms is nil' do
      let(:algorithms) { nil }
      let(:preferred_algorithm) { 'HS256' }

      it 'returns an empty array' do
        is_expected.to eq([])
      end
    end
  end

  describe '.find' do
    it 'resolves algorithms regardless of case or symbol input' do
      hs256 = described_class.find('HS256')
      expect(described_class.find('hs256')).to eq(hs256)
      expect(described_class.find('Hs256')).to eq(hs256)
      expect(described_class.find(:HS256)).to eq(hs256)
      expect(described_class.find(:hs256)).to eq(hs256)
      expect(described_class.find('UNKNOWN')).to eq(JWT::JWA::Unsupported)
    end

    context 'when an algorithm is registered again with a different case' do
      let(:replacement) { JWT::JWA::Hmac.new('hs256', OpenSSL::Digest::SHA256) }

      around do |example|
        original = described_class.find('HS256')
        example.run
      ensure
        described_class.register_algorithm(original)
      end

      it 'returns the new algorithm for every case' do
        described_class.register_algorithm(replacement)

        expect(['HS256', 'hs256', :HS256].map { |name| described_class.find(name) }).to all(be(replacement))
      end
    end
  end
end
