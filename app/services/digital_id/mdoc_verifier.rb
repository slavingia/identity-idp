# frozen_string_literal: true

module DigitalId
  # Verifies an ISO 18013-5 DeviceResponse holding one document.
  #
  # Issuer data authentication (section 9.1.2): the mobile security object is
  # signed by a document signer certificate that chains to a trusted issuer,
  # every certificate and the security object are within their validity, and
  # each disclosed element hashes to the digest the issuer signed.
  #
  # mdoc authentication (section 9.1.3): the device key named in the security
  # object signed the session transcript, so the response was made for this
  # request by the device the document was issued to. Only the signature form
  # is accepted. The MAC form needs a reader key agreed in a session, and none
  # of the transports here has one.
  class MdocVerifier
    Result = Struct.new(
      :success, :error, :doc_type, :elements, :issuer, :valid_until, keyword_init: true
    ) do
      alias_method :success?, :success
    end

    DIGESTS = { 'SHA-256' => 'SHA256', 'SHA-384' => 'SHA384', 'SHA-512' => 'SHA512' }.freeze
    EMBEDDED = 24
    MAX_CHAIN = 4

    # @param [String] device_response The CBOR bytes
    # @param [Array<Array>] session_transcripts The transcripts the response may be bound to. One
    #   is normal; more are given when a document leaves an encoding open.
    # @param [Hash{String => Array<String>}] trusted_issuers PEM certificates by document type
    def initialize(device_response:, session_transcripts:, trusted_issuers:, now: Time.zone.now)
      @device_response = device_response
      @session_transcripts = session_transcripts
      @trusted_issuers = trusted_issuers.to_h
      @now = now
    end

    def call
      document = single_document
      doc_type = document['docType']
      issuer_auth = document.dig('issuerSigned', 'issuerAuth')
      signer, *intermediates = Cose.certificates(issuer_auth)
      raise Error.new(:issuer_certificate) if signer.nil?

      root = trusted_chain!(signer, intermediates, doc_type)
      raise Error.new(:issuer_signature) if !Cose.verify_sign1(issuer_auth, signer.public_key)

      mso = security_object(issuer_auth)
      check_security_object!(mso, doc_type, signer)
      elements = disclosed_elements(document, mso)
      check_device_signature!(document, mso, doc_type)

      Result.new(
        success: true,
        doc_type:,
        elements:,
        issuer: root.subject.to_s,
        valid_until: time(mso.dig('validityInfo', 'validUntil')),
      )
    rescue Error => error
      Result.new(success: false, error: error.code, elements: {})
    rescue CBOR::MalformedFormatError, EOFError, TypeError, NoMethodError, ArgumentError
      Result.new(success: false, error: :malformed, elements: {})
    end

    private

    attr_reader :device_response, :session_transcripts, :trusted_issuers, :now

    def single_document
      response = CBOR.decode(device_response.b)
      documents = response.is_a?(Hash) ? response['documents'] : nil
      raise Error.new(:malformed) if !documents.is_a?(Array) || documents.size != 1
      raise Error.new(:status) if response['status'] != 0
      raise Error.new(:version) if response['version'].to_s.to_f < 1.0
      documents.first
    end

    def trusted_chain!(signer, intermediates, doc_type)
      roots = Array(trusted_issuers[doc_type]).map { |pem| OpenSSL::X509::Certificate.new(pem) }
      raise Error.new(:untrusted_issuer) if roots.empty?

      certificate = signer
      MAX_CHAIN.times do
        raise Error.new(:issuer_certificate_validity) if !valid_now?(certificate)
        root = roots.find { |candidate| issued_by?(certificate, candidate) }
        if root
          raise Error.new(:issuer_certificate_validity) if !valid_now?(root)
          return root
        end
        certificate = intermediates.find { |candidate| issued_by?(certificate, candidate) }
        break if certificate.nil?
      end
      raise Error.new(:untrusted_issuer)
    end

    def issued_by?(certificate, issuer)
      certificate.issuer.eql?(issuer.subject) && certificate.verify(issuer.public_key)
    rescue OpenSSL::OpenSSLError
      false
    end

    def valid_now?(certificate)
      certificate.not_before <= now && now <= certificate.not_after
    end

    def security_object(issuer_auth)
      embedded = CBOR.decode(issuer_auth[2])
      raise Error.new(:malformed) if !embedded.is_a?(CBOR::Tagged) || embedded.tag != EMBEDDED
      CBOR.decode(embedded.value)
    end

    def check_security_object!(mso, doc_type, signer)
      raise Error.new(:doc_type) if mso['docType'] != doc_type
      raise Error.new(:version) if mso['version'].to_s.to_f < 1.0
      valid_from = time(mso.dig('validityInfo', 'validFrom'))
      valid_until = time(mso.dig('validityInfo', 'validUntil'))
      raise Error.new(:malformed) if valid_from.nil? || valid_until.nil?
      raise Error.new(:not_yet_valid) if now < valid_from
      raise Error.new(:expired) if now > valid_until
      signed = time(mso.dig('validityInfo', 'signed'))
      in_signer_validity = signed.nil? ||
                           (signer.not_before <= signed && signed <= signer.not_after)
      raise Error.new(:issuer_certificate_validity) if !in_signer_validity
    end

    def disclosed_elements(document, mso)
      digest = DIGESTS[mso['digestAlgorithm']]
      raise Error.new(:digest_algorithm) if digest.nil?

      elements = {}
      document.dig('issuerSigned', 'nameSpaces').to_h.each do |namespace, items|
        items.each do |item_bytes|
          raise Error.new(:malformed) if !item_bytes.is_a?(CBOR::Tagged)
          item = CBOR.decode(item_bytes.value)
          expected = mso.dig('valueDigests', namespace).to_h[item['digestID']]
          actual = OpenSSL::Digest.digest(digest, CBOR.encode(item_bytes))
          raise Error.new(:element_digest) if expected.nil? || !secure_equal?(expected, actual)
          elements["#{namespace}/#{item['elementIdentifier']}"] = plain(item['elementValue'])
        end
      end
      elements
    end

    def check_device_signature!(document, mso, doc_type)
      device_auth = document.dig('deviceSigned', 'deviceAuth').to_h
      raise Error.new(:device_mac_unsupported) if device_auth['deviceMac']
      signature = device_auth['deviceSignature']
      raise Error.new(:device_signature) if signature.nil?

      device_key = Cose.public_key(mso.dig('deviceKeyInfo', 'deviceKey'))
      name_spaces = document.dig('deviceSigned', 'nameSpaces')
      raise Error.new(:malformed) if !name_spaces.is_a?(CBOR::Tagged)
      bound = session_transcripts.any? do |transcript|
        authentication = ['DeviceAuthentication', transcript, doc_type, name_spaces]
        payload = CBOR.encode(CBOR::Tagged.new(EMBEDDED, CBOR.encode(authentication)))
        Cose.verify_sign1(signature, device_key, payload:)
      end
      raise Error.new(:device_signature) if !bound
    end

    def secure_equal?(expected, actual)
      expected.is_a?(String) && ActiveSupport::SecurityUtils.secure_compare(expected.b, actual)
    end

    def time(value)
      value = value.value if value.is_a?(CBOR::Tagged)
      value.is_a?(String) ? Time.iso8601(value) : nil
    rescue ArgumentError
      nil
    end

    def plain(value)
      case value
      when CBOR::Tagged then plain(value.value)
      when Hash then value.transform_values { |inner| plain(inner) }
      when Array then value.map { |inner| plain(inner) }
      else value
      end
    end
  end
end
