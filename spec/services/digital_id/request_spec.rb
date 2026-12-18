require 'rails_helper'

RSpec.describe DigitalId::Request do
  include DigitalIdHelper

  subject(:request) { described_class.generate }

  let(:reader_key) { OpenSSL::PKey::EC.generate('prime256v1') }
  let(:reader_certificate) do
    digital_id_certificate(subject: '/C=US/CN=Spec Reader', key: reader_key)
  end
  let(:origin) { 'https://idp.example' }
  let(:documents) do
    {
      'org.iso.23220.photoid.1' => {
        'org.iso.23220.1' => %w[family_name_unicode given_name_unicode birth_date],
      },
    }
  end

  before do
    allow(IdentityConfig.store).to receive_messages(
      digital_id_trusted_issuers: digital_id_trusted_issuers,
      digital_id_requested_documents: documents,
      digital_id_openid4vp_certificate: reader_certificate.to_pem,
      digital_id_openid4vp_private_key: reader_key.to_pem,
      digital_id_iso_mdoc_certificate: reader_certificate.to_pem,
      digital_id_iso_mdoc_private_key: reader_key.to_pem,
      digital_id_google_rp_metadata: 'bWV0YWRhdGE',
    )
  end

  it 'survives being kept in a session' do
    restored = described_class.from_session(request.to_session)

    expect(restored.nonce).to eq(request.nonce)
    expect(restored.iso_encryption_info).to eq(request.iso_encryption_info)
    expect(described_class.from_session(nil)).to be_nil
  end

  describe '#openid4vp_request' do
    let(:jws) { request.openid4vp_request(expected_origins: [origin]) }
    let(:header) { JSON.parse(DigitalId::Jose.decode64(jws.split('.')[0])) }
    let(:payload) { JSON.parse(DigitalId::Jose.decode64(jws.split('.')[1])) }

    it 'is signed by the configured certificate, which it carries' do
      input = jws.split('.')[0, 2].join('.')
      signature = DigitalId::Jose.der_signature(DigitalId::Jose.decode64(jws.split('.')[2]))
      carried = OpenSSL::X509::Certificate.new(Base64.strict_decode64(header['x5c'].first))

      expect(header).to include('alg' => 'ES256', 'typ' => 'oauth-authz-req+jwt')
      expect(carried.to_der).to eq(reader_certificate.to_der)
      expect(carried.public_key.verify('SHA256', signature, input)).to eq(true)
    end

    it 'names the client by the hash of that certificate, and the origins it expects' do
      fingerprint = OpenSSL::Digest::SHA256.digest(reader_certificate.to_der)

      expect(payload['client_id']).to eq("x509_hash:#{DigitalId::Jose.encode64(fingerprint)}")
      expect(payload['expected_origins']).to eq([origin])
      expect(payload).to include(
        'response_type' => 'vp_token', 'response_mode' => 'dc_api.jwt', 'nonce' => request.nonce,
      )
    end

    it 'asks for the configured elements and gives the key to encrypt to' do
      credential = payload['dcql_query']['credentials'].first
      key = payload['client_metadata']['jwks']['keys'].first

      expect(credential).to include(
        'format' => 'mso_mdoc', 'meta' => { 'doctype_value' => 'org.iso.23220.photoid.1' },
      )
      expect(credential['claims']).to include(
        'path' => %w[org.iso.23220.1 birth_date], 'intent_to_retain' => false,
      )
      expect(key).to include('alg' => 'ECDH-ES', 'use' => 'enc', 'kid' => '1')
      expect(DigitalId::Jose.public_key_from_jwk(key)).to eq(request.encryption_key.public_key)
      expect(payload['client_metadata']['gw_rp_metadata_bytes']).to eq('bWV0YWRhdGE')
    end

    it 'lets a wallet answer with any one of several document types' do
      allow(IdentityConfig.store).to receive_messages(
        digital_id_trusted_issuers: digital_id_trusted_issuers.merge(
          'com.google.wallet.idcard.1' => ['pem'],
        ),
        digital_id_requested_documents: documents.merge(
          'com.google.wallet.idcard.1' => { 'com.google.wallet.idcard.1' => ['family_name'] },
          'org.iso.18013.5.1.mDL' => { 'org.iso.18013.5.1' => ['family_name'] },
        ),
      )

      expect(payload['dcql_query']['credentials'].map { |one| one['meta']['doctype_value'] })
        .to eq(%w[org.iso.23220.photoid.1 com.google.wallet.idcard.1])
      expect(payload['dcql_query']['credential_sets']).to eq([{ 'options' => [['id0'], ['id1']] }])
    end
  end

  describe '#iso_mdoc_request' do
    let(:iso) { request.iso_mdoc_request(origin:) }
    let(:device_request) { CBOR.decode(DigitalId::Jose.decode64(iso[:deviceRequest])) }
    let(:encryption_info) { CBOR.decode(DigitalId::Jose.decode64(iso[:encryptionInfo])) }

    # The shape of the sample request in Apple's "Requesting a mobile document on the web"
    it 'has the encryption info of the sample in Apple\'s documentation' do
      sample = CBOR.decode(
        DigitalId::Jose.decode64(
          'gmVkY2FwaaJlbm9uY2VYIPlv505ZK3Y93ZZhO-Wi4HqqHWHismrehHtGtNx3fxOxcnJlY2lwaWVudFB1Ymxp' \
          'Y0tleaQBAiABIVggrlztqHsaR_OK3Npf8eTvG6AZWNxJsb69ZTFIPJcUR-0iWCCbWR3FyNPy2ysLKoiTysxI' \
          '7LjxvcRnfNsB-JLDNmZdDw',
        ),
      )

      expect(encryption_info[0]).to eq(sample[0])
      expect(encryption_info[1].keys).to eq(sample[1].keys)
      expect(encryption_info[1]['nonce'].encoding).to eq(sample[1]['nonce'].encoding)
      expect(encryption_info[1]['recipientPublicKey'].keys)
        .to eq(sample[1]['recipientPublicKey'].keys)
      expect(encryption_info[1]['recipientPublicKey'].values_at(1, -1)).to eq([2, 1])
    end

    it 'asks for the configured elements without intent to retain' do
      items = CBOR.decode(device_request['docRequests'].first['itemsRequest'].value)

      expect(items).to eq(
        'docType' => 'org.iso.23220.photoid.1',
        'nameSpaces' => {
          'org.iso.23220.1' => {
            'family_name_unicode' => false, 'given_name_unicode' => false, 'birth_date' => false
          },
        },
      )
    end

    it 'signs each document request over the transcript for the origin' do
      doc_request = device_request['docRequests'].first
      transcript = DigitalId::SessionTranscript.iso_dcapi(
        encryption_info: iso[:encryptionInfo], origin:,
      )
      payload = CBOR.encode(
        CBOR::Tagged.new(
          24, CBOR.encode(['ReaderAuthentication', transcript, doc_request['itemsRequest']])
        ),
      )
      carried = DigitalId::Cose.certificates(doc_request['readerAuth']).first

      expect(carried.to_der).to eq(reader_certificate.to_der)
      expect(
        DigitalId::Cose.verify_sign1(doc_request['readerAuth'], carried.public_key, payload:),
      ).to eq(true)
    end
  end

  describe '#digital_credential_requests' do
    it 'offers the protocols asked for, in order' do
      requests = request.digital_credential_requests(
        formats: %w[org_iso_mdoc openid4vp_dc_api], origin:,
      )

      expect(requests.map { |one| one[:protocol] }).to eq(%w[org-iso-mdoc openid4vp-v1-signed])
      expect(requests.last[:data][:request]).to be_a(String)
    end
  end

  describe DigitalId::Config do
    it 'offers nothing until an issuer is trusted' do
      allow(IdentityConfig.store).to receive(:digital_id_trusted_issuers).and_return({})

      expect(described_class.web_formats).to eq([])
      expect(described_class.app_formats).to eq([])
    end

    it 'offers a format only when what it needs is configured' do
      expect(described_class.web_formats).to eq(%w[org_iso_mdoc openid4vp_dc_api])
      expect(described_class.app_formats).to eq(['openid4vp_dc_api'])

      allow(IdentityConfig.store).to receive(:digital_id_openid4vp_private_key).and_return('')

      expect(described_class.web_formats).to eq(['org_iso_mdoc'])
    end
  end
end
