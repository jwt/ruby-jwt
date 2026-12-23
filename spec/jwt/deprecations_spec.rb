# frozen_string_literal: true

RSpec.describe JWT::Deprecations do
  describe '.warning' do
    let(:message) { "#{RSpec.current_example.full_description} is deprecated" }

    context 'when deprecation_warnings is :warn' do
      before { JWT.configuration.deprecation_warnings = :warn }

      it 'prints the warning every time' do
        expect do
          described_class.warning(message)
          described_class.warning(message)
        end.to output("[DEPRECATION WARNING] #{message}\n" * 2).to_stderr
      end
    end

    context 'when deprecation_warnings is :once' do
      before { JWT.configuration.deprecation_warnings = :once }

      it 'prints each warning once' do
        expect do
          described_class.warning(message)
          described_class.warning(message)
        end.to output("[DEPRECATION WARNING] #{message}\n").to_stderr
      end
    end

    context 'when deprecation_warnings is :silent' do
      before { JWT.configuration.deprecation_warnings = :silent }

      it 'prints nothing' do
        expect { described_class.warning(message) }.not_to output.to_stderr
      end
    end
  end
end
