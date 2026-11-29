# frozen_string_literal: true

RSpec.describe JWT::JSON do
  it 'keeps malformed input containing the words duplicate key a generic parse error' do
    expect { described_class.parse('invalid duplicate key') }.to raise_error(JSON::ParserError)
  end

  it 'uses the parser without options when permissive mode is selected on an older json' do
    stub_const('JSON::VERSION', '2.9.1')
    JWT.configuration.decode.allow_duplicate_json_keys = true
    expect(JSON).to receive(:parse).with('{}').and_call_original
    expect(described_class.parse('{}')).to eq({})
  end

  it 'rejects invalid settings' do
    expect { JWT.configuration.decode.allow_duplicate_json_keys = 'false' }.to raise_error(ArgumentError)
  end

  it 'does not expose the duplicated name in a malformed token error', if: described_class.supports_duplicate_key_detection? do
    JWT.configuration.decode.allow_duplicate_json_keys = false
    expect { described_class.parse('{"private":1,"private":2}') }.to raise_error(JWT::MalformedTokenError, 'Duplicate JSON key') do |error|
      expect(error.cause).to be_nil
    end
  end

  %w[2.9.1 2.13.2 2.14.0 2.15.2 2.16.0 2.17.1.1 2.18.2 2.19.1].each do |version|
    it "rejects strict mode at configuration time with json #{version}" do
      stub_const('JSON::VERSION', version)
      expect { JWT.configuration.decode.allow_duplicate_json_keys = false }.to raise_error(JWT::UnsupportedJSONVersion)
    end
  end

  %w[2.13.0 2.13.1 2.15.2.1 2.17.1.2 2.18.3 2.19.2 3.0.0].each do |version|
    it "allows strict mode with json #{version}" do
      stub_const('JSON::VERSION', version)
      expect { JWT.configuration.decode.allow_duplicate_json_keys = false }.not_to raise_error
    end
  end
end
