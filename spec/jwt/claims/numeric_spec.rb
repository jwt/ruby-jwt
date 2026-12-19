# frozen_string_literal: true

RSpec.describe JWT::Claims::Numeric do
  shared_examples_for 'a NumericDate claim' do |claim|
    context "when #{claim} payload is an integer" do
      let(:claims) { { claim => 12_345 } }

      it 'does not raise error' do
        expect { subject }.not_to raise_error
      end

      context 'and key is a string' do
        let(:claims) { { claim.to_s => 43.32 } }

        it 'does not raise error' do
          expect { subject }.not_to raise_error
        end
      end
    end

    context "when #{claim} payload is a float" do
      let(:claims) { { claim => 43.32 } }

      it 'does not raise error' do
        expect { subject }.not_to raise_error
      end
    end

    context "when #{claim} payload is a string" do
      let(:claims) { { claim => '1' } }

      it 'raises error' do
        expect { subject }.to raise_error(JWT::InvalidPayload)
      end

      context 'and key is a string' do
        let(:claims) { { claim.to_s => '1' } }

        it 'raises error' do
          expect { subject }.to raise_error(JWT::InvalidPayload)
        end
      end
    end

    context "when #{claim} payload is a Time object" do
      let(:claims) { { claim => Time.now } }

      it 'raises error' do
        expect { subject }.to raise_error(JWT::InvalidPayload)
      end
    end

    [Float::INFINITY, -Float::INFINITY, Float::NAN].each do |non_finite|
      context "when #{claim} payload is #{non_finite}" do
        let(:claims) { { claim => non_finite } }

        it 'raises error' do
          expect { subject }.to raise_error(JWT::InvalidPayload, "#{claim} claim must be a finite Numeric value")
        end
      end
    end

    context "when #{claim} is given as both a symbol and a string and one is not numeric" do
      let(:claims) { { claim => 12_345, claim.to_s => 'not_a_number' } }

      it 'raises error' do
        expect { subject }.to raise_error(JWT::InvalidPayload, "#{claim} claim must be a Numeric value but it is a String")
      end
    end

    context "when #{claim} payload is a string" do
      let(:claims) { { claim => '1' } }

      it 'raises error' do
        expect { subject }.to raise_error(JWT::InvalidPayload)
      end
    end
  end

  let(:validator) { described_class.new }

  describe '#verify!' do
    subject { validator.verify!(context: JWT::Claims::VerificationContext.new(payload: claims)) }
    context 'exp claim' do
      it_should_behave_like 'a NumericDate claim', :exp
    end

    context 'iat claim' do
      it_should_behave_like 'a NumericDate claim', :iat
    end

    context 'nbf claim' do
      it_should_behave_like 'a NumericDate claim', :nbf
    end
  end

  describe 'use via ::JWT::Claims.verify_payload!' do
    subject { JWT::Claims.verify_payload!(claims, :numeric) }

    context 'exp claim' do
      it_should_behave_like 'a NumericDate claim', :exp
    end

    context 'iat claim' do
      it_should_behave_like 'a NumericDate claim', :iat
    end

    context 'nbf claim' do
      it_should_behave_like 'a NumericDate claim', :nbf
    end
  end
end
