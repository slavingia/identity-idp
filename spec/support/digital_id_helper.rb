# Builds issuers, mobile documents and wallet answers for specs, with keys the
# specs generate themselves. Nothing here comes from a real wallet.
module DigitalIdHelper
  CURVE = 'prime256v1'.freeze

  def digital_id_certificate(subject:, key:, issuer: nil, issuer_key: nil, ca: false,
                             not_before: 1.day.ago, not_after: 1.year.from_now)
    certificate = OpenSSL::X509::Certificate.new
    certificate.version = 2
    certificate.serial = SecureRandom.random_number(2 ** 64)
    certificate.subject = OpenSSL::X509::Name.parse(subject)
    certificate.issuer = issuer ? issuer.subject : certificate.subject
    certificate.public_key = key
    certificate.not_before = not_before
    certificate.not_after = not_after
    extensions = OpenSSL::X509::ExtensionFactory.new
    extensions.subject_certificate = certificate
    extensions.issuer_certificate = issuer || certificate
    certificate.add_extension(
      extensions.create_extension('basicConstraints', ca ? 'CA:TRUE' : 'CA:FALSE', true),
    )
    certificate.sign(issuer_key || key, OpenSSL::Digest.new('SHA256'))
    certificate
  end

  def digital_id_issuer
    @digital_id_issuer ||= begin
      root_key = OpenSSL::PKey::EC.generate(CURVE)
      signer_key = OpenSSL::PKey::EC.generate(CURVE)
      root = digital_id_certificate(subject: '/C=US/CN=Spec IACA', key: root_key, ca: true)
      signer = digital_id_certificate(
        subject: '/C=US/CN=Spec Document Signer', key: signer_key, issuer: root,
        issuer_key: root_key
      )
      { root:, root_key:, signer:, signer_key: }
    end
  end

  def digital_id_device_key
    @digital_id_device_key ||= OpenSSL::PKey::EC.generate(CURVE)
  end

  def digital_id_default_elements
    {
      'org.iso.23220.1' => {
        'family_name_unicode' => 'Eriksson',
        'given_name_unicode' => 'Anna Maria',
        'birth_date' => { 'birth_date' => CBOR::Tagged.new(1004, '1974-08-12') },
        'document_number' => 'L898902C3',
        'issuing_country' => 'US',
      },
    }
  end

  # @return [String] DeviceResponse CBOR bytes
  def digital_id_device_response(
    session_transcript:,
    doc_type: 'org.iso.23220.photoid.1',
    elements: digital_id_default_elements,
    issuer: digital_id_issuer,
    device_key: digital_id_device_key,
    valid_from: 1.day.ago,
    valid_until: 30.days.from_now,
    signing_key: device_key,
    device_mac: false
  )
    digest_id = 0
    value_digests = {}
    name_spaces = elements.to_h do |name_space, values|
      items = values.map do |identifier, value|
        digest_id += 1
        item = CBOR::Tagged.new(
          24,
          CBOR.encode(
            'digestID' => digest_id, 'random' => SecureRandom.bytes(16),
            'elementIdentifier' => identifier, 'elementValue' => value
          ),
        )
        (value_digests[name_space] ||= {})[digest_id] =
          OpenSSL::Digest::SHA256.digest(CBOR.encode(item))
        item
      end
      [name_space, items]
    end
    yield name_spaces, value_digests if block_given?

    mso = {
      'version' => '1.0',
      'digestAlgorithm' => 'SHA-256',
      'valueDigests' => value_digests,
      'deviceKeyInfo' => { 'deviceKey' => DigitalId::Cose.key(device_key) },
      'docType' => doc_type,
      'validityInfo' => {
        'signed' => CBOR::Tagged.new(0, [valid_from, Time.zone.now].min.utc.iso8601),
        'validFrom' => CBOR::Tagged.new(0, valid_from.utc.iso8601),
        'validUntil' => CBOR::Tagged.new(0, valid_until.utc.iso8601),
      },
    }
    issuer_auth = DigitalId::Cose.sign1(
      issuer[:signer_key],
      payload: CBOR.encode(CBOR::Tagged.new(24, CBOR.encode(mso))),
      unprotected: { DigitalId::Cose::X5CHAIN => issuer[:signer].to_der },
    )
    device_name_spaces = CBOR::Tagged.new(24, CBOR.encode({}))
    authentication = CBOR.encode(
      CBOR::Tagged.new(
        24,
        CBOR.encode(['DeviceAuthentication', session_transcript, doc_type, device_name_spaces]),
      ),
    )
    device_signature = DigitalId::Cose.sign1(signing_key, payload: authentication, detached: true)
    device_auth =
      device_mac ? { 'deviceMac' => device_signature } : { 'deviceSignature' => device_signature }

    CBOR.encode(
      'version' => '1.0',
      'documents' => [
        {
          'docType' => doc_type,
          'issuerSigned' => { 'nameSpaces' => name_spaces, 'issuerAuth' => issuer_auth },
          'deviceSigned' => { 'nameSpaces' => device_name_spaces, 'deviceAuth' => device_auth },
        },
      ],
      'status' => 0,
    )
  end

  def digital_id_trusted_issuers(doc_type = 'org.iso.23220.photoid.1')
    { doc_type => [digital_id_issuer[:root].to_pem] }
  end

  def digital_id_jwe(plaintext, recipient_key, enc: 'A128GCM', apv: nil)
    ephemeral = OpenSSL::PKey::EC.generate(CURVE)
    header = {
      'alg' => 'ECDH-ES',
      'enc' => enc,
      'kid' => '1',
      'epk' => DigitalId::Jose.public_jwk(ephemeral),
    }
    header['apv'] = DigitalId::Jose.encode64(apv) if apv
    protected_header = DigitalId::Jose.encode64(JSON.generate(header))
    length = DigitalId::Jose::ENCRYPTIONS.fetch(enc)
    key = DigitalId::Jose.concat_kdf(
      ephemeral.dh_compute_key(recipient_key.public_key), header, length
    )
    cipher = OpenSSL::Cipher.new("aes-#{length * 8}-gcm").encrypt
    cipher.key = key
    iv = cipher.random_iv
    cipher.auth_data = protected_header
    ciphertext = cipher.update(plaintext) + cipher.final
    [
      protected_header, '', DigitalId::Jose.encode64(iv), DigitalId::Jose.encode64(ciphertext),
      DigitalId::Jose.encode64(cipher.auth_tag)
    ].join('.')
  end

  # What Credential Manager or a browser returns for openid4vp-v1-signed
  def digital_id_openid4vp_response(request:, origin:, nonce: request.nonce, **mdoc)
    thumbprint = DigitalId::Jose.thumbprint(DigitalId::Jose.public_jwk(request.encryption_key))
    transcript = DigitalId::SessionTranscript.openid4vp_dcapi(
      origin:, nonce:, jwk_thumbprint: thumbprint,
    )
    device_response = digital_id_device_response(session_transcript: transcript, **mdoc)
    payload = JSON.generate('vp_token' => { 'id0' => [DigitalId::Jose.encode64(device_response)] })
    {
      'protocol' => 'openid4vp-v1-signed',
      'data' => { 'response' => digital_id_jwe(payload, request.encryption_key) },
    }
  end

  # What a browser returns for org-iso-mdoc
  def digital_id_iso_mdoc_response(request:, origin:, encryption_info: request.iso_encryption_info,
                                   **mdoc)
    transcript = DigitalId::SessionTranscript.iso_dcapi(encryption_info:, origin:)
    device_response = digital_id_device_response(session_transcript: transcript, **mdoc)
    enc, cipher_text = DigitalId::Hpke.seal(
      recipient_public_key: request.encryption_key, info: CBOR.encode(transcript),
      plaintext: device_response
    )
    encrypted = CBOR.encode(['dcapi', { 'enc' => enc, 'cipherText' => cipher_text }])
    {
      'protocol' => 'org-iso-mdoc',
      'data' => { 'response' => DigitalId::Jose.encode64(encrypted) },
    }
  end

  # base64 of what PKIdentityDocument.encryptedData would hold
  def digital_id_apple_response(nonce:, recipient_key:, merchant_id:, team_id:, wrapped_info: false,
                                **mdoc)
    public_key_hash = OpenSSL::Digest::SHA256.digest(
      recipient_key.public_key.to_octet_string(:uncompressed),
    )
    transcript = DigitalId::SessionTranscript.apple_in_app(
      nonce: nonce.b, merchant_id:, team_id:, public_key_hash:,
    )
    info = CBOR.encode(transcript)
    info = CBOR.encode(CBOR::Tagged.new(24, info)) if wrapped_info
    device_response = digital_id_device_response(session_transcript: transcript, **mdoc)
    enc, data = DigitalId::Hpke.seal(
      recipient_public_key: recipient_key, info:,
      plaintext: CBOR.encode('identity' => CBOR.decode(device_response))
    )
    Base64.strict_encode64(
      CBOR.encode(
        'algorithm' => 'APPLE-HPKE-v1',
        'params' => {
          'mode' => 0,
          'pkEm' => enc,
          'pkRHash' => public_key_hash,
          'infoHash' => OpenSSL::Digest::SHA256.digest(info),
        },
        'data' => data,
      ),
    )
  end
end
