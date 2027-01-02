# frozen_string_literal: true

RSpec.describe JWT::Claims::KnownCrit do
  subject(:verify!) { described_class.new(known_crits: known_crits).verify!(context: SpecSupport::Token.new(header: header)) }

  let(:known_crits) { [] }
  let(:header) { {} }

  context 'when the header has no crit' do
    it 'does not raise an error' do
      expect(verify!).to eq(nil)
    end
  end

  context 'when crit is null' do
    let(:header) { { 'crit' => nil } }

    it 'raises JWT::InvalidCritError' do
      expect { verify! }.to raise_error(JWT::InvalidCritError, 'Crit header should be a non-empty array of strings')
    end
  end

  context 'when crit is not an array' do
    let(:header) { { 'crit' => 'urn:example:ext' } }

    it 'raises JWT::InvalidCritError' do
      expect { verify! }.to raise_error(JWT::InvalidCritError, 'Crit header should be a non-empty array of strings')
    end
  end

  context 'when crit lists only known extensions' do
    let(:header) { { 'crit' => %w[urn:example:ext1 urn:example:ext2], 'urn:example:ext1' => true, 'urn:example:ext2' => true } }
    let(:known_crits) { %w[urn:example:ext1 urn:example:ext2 urn:example:ext3] }

    it 'does not raise an error' do
      expect(verify!).to eq(nil)
    end
  end

  context 'when crit lists a known extension that is missing from the header' do
    let(:header) { { 'crit' => %w[urn:example:ext1 urn:example:ext2], 'urn:example:ext1' => true } }
    let(:known_crits) { %w[urn:example:ext1 urn:example:ext2] }

    it 'raises JWT::InvalidCritError naming the missing parameter' do
      expect { verify! }.to raise_error(JWT::InvalidCritError, 'Crit header lists parameters missing from the header: urn:example:ext2')
    end
  end

  context 'when crit lists an unknown extension' do
    let(:header) { { 'crit' => %w[urn:example:ext1 urn:example:unknown] } }
    let(:known_crits) { %w[urn:example:ext1] }

    it 'raises JWT::InvalidCritError naming the unknown extension' do
      expect { verify! }.to raise_error(JWT::InvalidCritError, 'Crit header contains unknown extensions: urn:example:unknown')
    end
  end

  [[], [1], [nil], [false], [['b64']], ['b64', {}]].each do |crit|
    context "when crit is #{crit.inspect}" do
      let(:header) { { 'crit' => crit } }

      it 'raises JWT::InvalidCritError' do
        expect { verify! }.to raise_error(JWT::InvalidCritError, 'Crit header should be a non-empty array of strings')
      end
    end
  end

  context 'when crit lists an unknown extension more than once' do
    let(:header) { { 'crit' => %w[urn:example:unknown urn:example:unknown] } }

    it 'names the extension once' do
      expect { verify! }.to raise_error(JWT::InvalidCritError, 'Crit header contains unknown extensions: urn:example:unknown')
    end
  end

  context 'when crit lists b64' do
    let(:header) { { 'crit' => %w[b64], 'b64' => true } }

    it 'does not raise an error, because the gem supports b64' do
      expect(verify!).to eq(nil)
    end
  end

  context 'when crit lists b64 and the header has no b64 parameter' do
    let(:header) { { 'crit' => %w[b64] } }

    it 'raises JWT::InvalidCritError' do
      expect { verify! }.to raise_error(JWT::InvalidCritError, 'Crit header lists parameters missing from the header: b64')
    end
  end

  context 'when no extensions are known' do
    let(:header) { { 'crit' => %w[b64 urn:example:ext] } }

    it 'rejects every extension except b64' do
      expect { verify! }.to raise_error(JWT::InvalidCritError, 'Crit header contains unknown extensions: urn:example:ext')
    end
  end

  context 'when the known extensions are given as symbols' do
    let(:header) { { 'crit' => %w[ext], 'ext' => true } }
    let(:known_crits) { [:ext] }

    it 'does not raise an error' do
      expect(verify!).to eq(nil)
    end
  end
end
