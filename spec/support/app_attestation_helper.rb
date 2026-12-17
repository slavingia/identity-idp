# Builds App Attest and Android key attestation objects signed by certificate
# authorities made for the test, in the shape real devices produce.
module AppAttestationHelper
  APPLE_NONCE_OID = '1.2.840.113635.100.8.2'.freeze
  ANDROID_KEY_DESCRIPTION_OID = '1.3.6.1.4.1.11129.2.1.17'.freeze

  def attestation_root
    @attestation_root ||= begin
      key = OpenSSL::PKey::EC.generate('prime256v1')
      [key, issue_attestation_certificate(subject: 'Test Root', key:, ca: true)]
    end
  end

  def attestation_intermediate
    @attestation_intermediate ||= begin
      root_key, root_certificate = attestation_root
      key = OpenSSL::PKey::EC.generate('prime256v1')
      certificate = issue_attestation_certificate(
        subject: 'Test Intermediate',
        key:,
        ca: true,
        issuer_key: root_key,
        issuer_certificate: root_certificate,
      )
      [key, certificate]
    end
  end

  def issue_attestation_certificate(
    subject:,
    key:,
    ca: false,
    issuer_key: key,
    issuer_certificate: nil,
    extensions: []
  )
    certificate = OpenSSL::X509::Certificate.new
    certificate.version = 2
    certificate.serial = SecureRandom.random_number(2 ** 64)
    certificate.subject = OpenSSL::X509::Name.parse("/CN=#{subject}")
    certificate.issuer = issuer_certificate&.subject || certificate.subject
    certificate.public_key = key
    certificate.not_before = 1.day.ago
    certificate.not_after = 1.day.from_now
    factory = OpenSSL::X509::ExtensionFactory.new
    factory.subject_certificate = certificate
    factory.issuer_certificate = issuer_certificate || certificate
    certificate.add_extension(
      factory.create_extension('basicConstraints', ca ? 'CA:TRUE' : 'CA:FALSE', true),
    )
    extensions.each { |extension| certificate.add_extension(extension) }
    certificate.sign(issuer_key, 'SHA256')
    certificate
  end

  def raw_extension(oid, der)
    OpenSSL::X509::Extension.new(
      OpenSSL::ASN1::Sequence.new(
        [OpenSSL::ASN1::ObjectId.new(oid), OpenSSL::ASN1::OctetString.new(der)],
      ).to_der,
    )
  end

  def apple_key_id(key)
    Base64.strict_encode64(
      OpenSSL::Digest::SHA256.digest(key.public_key.to_octet_string(:uncompressed)),
    )
  end

  def apple_attestation(
    key:,
    app_id:,
    client_data:,
    aaguid: AppAttestation::AppleVerifier::PRODUCTION_AAGUID,
    counter: 0
  )
    credential_id = Base64.strict_decode64(apple_key_id(key))
    auth_data = [
      OpenSSL::Digest::SHA256.digest(app_id),
      "\x40".b,
      [counter].pack('N'),
      aaguid,
      [credential_id.bytesize].pack('n'),
      credential_id,
    ].join.b
    nonce = OpenSSL::Digest::SHA256.digest(auth_data + OpenSSL::Digest::SHA256.digest(client_data))
    nonce_extension = OpenSSL::ASN1::Sequence.new(
      [
        OpenSSL::ASN1::ASN1Data.new([OpenSSL::ASN1::OctetString.new(nonce)], 1, :CONTEXT_SPECIFIC),
      ],
    ).to_der
    intermediate_key, intermediate_certificate = attestation_intermediate
    certificate = issue_attestation_certificate(
      subject: 'Test App Attest Key',
      key:,
      issuer_key: intermediate_key,
      issuer_certificate: intermediate_certificate,
      extensions: [raw_extension(APPLE_NONCE_OID, nonce_extension)],
    )

    Base64.strict_encode64(
      {
        'fmt' => 'apple-appattest',
        'attStmt' => {
          'x5c' => [certificate.to_der.b, intermediate_certificate.to_der.b],
          'receipt' => ''.b,
        },
        'authData' => auth_data,
      }.to_cbor,
    )
  end

  def apple_assertion(key:, app_id:, client_data:, counter:)
    auth_data = [OpenSSL::Digest::SHA256.digest(app_id), "\x01".b, [counter].pack('N')].join.b
    nonce = OpenSSL::Digest::SHA256.digest(auth_data + OpenSSL::Digest::SHA256.digest(client_data))

    Base64.strict_encode64(
      { 'signature' => key.sign('SHA256', nonce).b, 'authenticatorData' => auth_data }.to_cbor,
    )
  end

  def android_key_id(key)
    Base64.strict_encode64(OpenSSL::Digest::SHA256.digest(key.public_to_der))
  end

  def android_attestation(
    key:,
    package_name:,
    signing_digest:,
    client_data:,
    security_level: 1,
    device_locked: true,
    verified_boot_state: 0
  )
    application_id = OpenSSL::ASN1::Sequence.new(
      [
        OpenSSL::ASN1::Set.new(
          [
            OpenSSL::ASN1::Sequence.new(
              [OpenSSL::ASN1::OctetString.new(package_name), OpenSSL::ASN1::Integer.new(1)],
            ),
          ],
        ),
        OpenSSL::ASN1::Set.new([OpenSSL::ASN1::OctetString.new([signing_digest].pack('H*'))]),
      ],
    ).to_der
    root_of_trust = OpenSSL::ASN1::Sequence.new(
      [
        OpenSSL::ASN1::OctetString.new("\x00".b * 32),
        OpenSSL::ASN1::Boolean.new(device_locked),
        OpenSSL::ASN1::Enumerated.new(verified_boot_state),
      ],
    )
    key_description = OpenSSL::ASN1::Sequence.new(
      [
        OpenSSL::ASN1::Integer.new(300),
        OpenSSL::ASN1::Enumerated.new(security_level),
        OpenSSL::ASN1::Integer.new(300),
        OpenSSL::ASN1::Enumerated.new(security_level),
        OpenSSL::ASN1::OctetString.new(OpenSSL::Digest::SHA256.digest(client_data)),
        OpenSSL::ASN1::OctetString.new(''.b),
        OpenSSL::ASN1::Sequence.new(
          [
            android_tagged(709, OpenSSL::ASN1::OctetString.new(application_id)),
          ],
        ),
        OpenSSL::ASN1::Sequence.new(
          [
            android_tagged(1, OpenSSL::ASN1::Set.new([OpenSSL::ASN1::Integer.new(2)])),
            android_tagged(702, OpenSSL::ASN1::Integer.new(0)),
            android_tagged(704, root_of_trust),
          ],
        ),
      ],
    ).to_der
    intermediate_key, intermediate_certificate = attestation_intermediate
    certificate = issue_attestation_certificate(
      subject: 'Android Keystore Key',
      key:,
      issuer_key: intermediate_key,
      issuer_certificate: intermediate_certificate,
      extensions: [raw_extension(ANDROID_KEY_DESCRIPTION_OID, key_description)],
    )

    [certificate, intermediate_certificate].map do |chain_certificate|
      Base64.strict_encode64(chain_certificate.to_der)
    end
  end

  def android_tagged(tag, value)
    OpenSSL::ASN1::ASN1Data.new([value], tag, :CONTEXT_SPECIFIC)
  end

  def android_assertion(key:, client_data:)
    Base64.strict_encode64(key.sign('SHA256', client_data))
  end
end
