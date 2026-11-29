# frozen_string_literal: true

RSpec.describe JWT::Base64 do
  describe '.url_decode' do
    it 'accepts padding and the standard alphabet by default' do
      expect(described_class.url_decode('Pz8_')).to eq('???')
      expect(described_class.url_decode('Pz8=')).to eq('??')
      expect(described_class.url_decode('Pz8/')).to eq('???')
    end

    context 'when strict' do
      it 'decodes unpadded base64url' do
        expect(described_class.url_decode('Pz8_', strict: true)).to eq('???')
        expect(described_class.url_decode('Pz8', strict: true)).to eq('??')
        expect(described_class.url_decode('', strict: true)).to eq('')
      end

      ['Pz8=', 'Pz8/', 'Pz8+', "Pz8_\n"].each do |encoded|
        it "rejects #{encoded.inspect}" do
          expect { described_class.url_decode(encoded, strict: true) }.to raise_error(JWT::Base64DecodeError, 'Invalid base64url encoding')
        end
      end

      it 'still rejects base64url that is not canonical' do
        expect { described_class.url_decode('QR', strict: true) }.to raise_error(JWT::Base64DecodeError, 'Invalid base64 encoding')
      end
    end
  end
end
