# frozen_string_literal: true

module JWT
  # If the x5c header certificate chain can be validated by trusted root
  # certificates, and none of the certificates are revoked, returns the public
  # key from the first certificate.
  # See https://tools.ietf.org/html/rfc7515#section-4.1.6
  class X5cKeyFinder
    MAX_CHAIN_LENGTH = 10
    SIGNING_KEY_USAGE_MASK = 0xC0 # RFC 5280 section 4.2.1.3: digitalSignature (bit 0) | nonRepudiation (bit 1)
    private_constant :SIGNING_KEY_USAGE_MASK

    def initialize(root_certificates, crls = nil)
      raise ArgumentError, 'Root certificates must be specified' unless root_certificates

      @store = build_store(root_certificates, crls)
    end

    def from(x5c_header_or_certificates)
      signing_certificate, *certificate_chain = parse_certificates(x5c_header_or_certificates)
      store_context = OpenSSL::X509::StoreContext.new(@store, signing_certificate, certificate_chain)

      if store_context.verify
        verify_key_usage!(signing_certificate)
        signing_certificate.public_key
      else
        error = "Certificate verification failed: #{store_context.error_string}."
        if (current_cert = store_context.current_cert)
          error = "#{error} Certificate subject: #{current_cert.subject}."
        end

        raise JWT::VerificationError, error
      end
    end

    private

    def build_store(root_certificates, crls)
      store = OpenSSL::X509::Store.new
      store.purpose = OpenSSL::X509::PURPOSE_ANY
      store.flags = OpenSSL::X509::V_FLAG_CRL_CHECK | OpenSSL::X509::V_FLAG_CRL_CHECK_ALL
      root_certificates.each { |certificate| store.add_cert(certificate) }
      crls&.each { |crl| store.add_crl(crl) }
      store
    end

    def verify_key_usage!(certificate)
      key_usage_extensions = certificate.extensions.select { |ext| ext.oid == 'keyUsage' }
      return if key_usage_extensions.empty?

      valid = key_usage_extensions.all? { |ext| signing_key_usage?(ext) }
      raise JWT::VerificationError, 'Certificate key usage does not permit digital signatures' unless valid
    end

    def signing_key_usage?(extension)
      bit_string = OpenSSL::ASN1.decode(OpenSSL::ASN1.decode(extension.to_der).value.last.value)
      bit_string.is_a?(OpenSSL::ASN1::BitString) && ((bit_string.value.getbyte(0) || 0) & SIGNING_KEY_USAGE_MASK).nonzero?
    rescue OpenSSL::ASN1::ASN1Error
      false
    end

    def parse_certificates(x5c_header_or_certificates)
      validate_x5c_array!(x5c_header_or_certificates)

      if x5c_header_or_certificates.all?(OpenSSL::X509::Certificate)
        x5c_header_or_certificates
      elsif x5c_header_or_certificates.all?(String)
        x5c_header_or_certificates.map do |encoded|
          OpenSSL::X509::Certificate.new(::JWT::Base64.url_decode(encoded))
        end
      else
        raise JWT::MalformedTokenError, 'Invalid x5c header parameter'
      end
    rescue OpenSSL::X509::CertificateError => e
      raise JWT::MalformedTokenError, "Invalid x5c certificate: #{e.message}"
    end

    def validate_x5c_array!(x5c_header_or_certificates)
      raise JWT::MalformedTokenError, 'Invalid x5c header parameter' unless x5c_header_or_certificates.is_a?(Array) && !x5c_header_or_certificates.empty?
      raise JWT::MalformedTokenError, "x5c header contains too many certificates (maximum #{MAX_CHAIN_LENGTH})" if x5c_header_or_certificates.size > MAX_CHAIN_LENGTH
    end
  end
end
