# frozen_string_literal: true

RSpec.describe 'Duplicate JSON keys' do
  let(:header) { '{"alg":"HS256"}' }
  let(:payload) { '{"sub":"first","sub":"last"}' }

  def compact_token(header, payload)
    [JWT::Base64.url_encode(header), JWT::Base64.url_encode(payload), 'sig'].join('.')
  end

  def check_duplicate(&read)
    if rejects_duplicates
      expect(&read).to raise_error(JWT::DuplicateKeyError, 'Duplicate JSON key')
    else
      expect(read.call).to eq('last')
    end
  end

  [nil, true, false].each do |setting|
    context "when allow_duplicate_json_keys is #{setting.inspect}", if: setting != false || JWT::JSON.supports_duplicate_key_detection? do
      before { JWT.configuration.decode.allow_duplicate_json_keys = setting }

      let(:rejects_duplicates) { setting == false || (setting.nil? && Gem::Version.new(JSON::VERSION) >= Gem::Version.new('3.0.0')) }

      it 'applies to repeated header parameters' do
        jwt = compact_token('{"alg":"HS256","kid":"first","kid":"last"}', '{}')
        check_duplicate { JWT.decode(jwt, nil, false).last.fetch('kid') }
        check_duplicate { JWT::EncodedToken.new(jwt).header.fetch('kid') }
      end

      it 'applies to repeated claims' do
        jwt = compact_token(header, payload)
        check_duplicate { JWT.decode(jwt, nil, false).first.fetch('sub') }
        check_duplicate { JWT::EncodedToken.new(jwt).unverified_payload.fetch('sub') }
      end

      it 'applies to an unencoded detached payload' do
        token = JWT::EncodedToken.new(compact_token('{"alg":"HS256","b64":false,"crit":["b64"]}', ''))
        token.encoded_payload = payload
        check_duplicate { token.unverified_payload.fetch('sub') }
      end
    end
  end
end
