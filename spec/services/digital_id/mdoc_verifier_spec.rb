require 'rails_helper'

RSpec.describe DigitalId::MdocVerifier do
  include DigitalIdHelper

  subject(:result) do
    described_class.new(
      device_response:, session_transcripts: [transcript], trusted_issuers:, now:,
    ).call
  end

  let(:now) { Time.zone.now }
  let(:transcript) do
    DigitalId::SessionTranscript.openid4vp_dcapi(
      origin: 'https://idp.example', nonce: 'nonce', jwk_thumbprint: 't' * 32,
    )
  end
  let(:trusted_issuers) { digital_id_trusted_issuers }
  let(:mdoc) { {} }
  let(:device_response) { digital_id_device_response(session_transcript: transcript, **mdoc) }

  it 'accepts a genuine document and returns its elements' do
    expect(result.error).to be_nil
    expect(result.success?).to eq(true)
    expect(result.doc_type).to eq('org.iso.23220.photoid.1')
    expect(result.issuer).to eq(digital_id_issuer[:root].subject.to_s)
    expect(result.elements).to include(
      'org.iso.23220.1/family_name_unicode' => 'Eriksson',
      'org.iso.23220.1/birth_date' => { 'birth_date' => '1974-08-12' },
      'org.iso.23220.1/document_number' => 'L898902C3',
    )
  end

  context 'with an element changed after the issuer signed' do
    let(:device_response) do
      digital_id_device_response(session_transcript: transcript) do |name_spaces, _digests|
        items = name_spaces['org.iso.23220.1']
        item = CBOR.decode(items[0].value).merge('elementValue' => 'Larsson')
        items[0] = CBOR::Tagged.new(24, CBOR.encode(item))
      end
    end

    it 'refuses it' do
      expect(result.error).to eq(:element_digest)
      expect(result.elements).to eq({})
    end
  end

  context 'with an element the issuer signed no digest for' do
    let(:device_response) do
      digital_id_device_response(session_transcript: transcript) do |_name_spaces, digests|
        digests['org.iso.23220.1'].delete(1)
      end
    end

    it 'refuses it' do
      expect(result.error).to eq(:element_digest)
    end
  end

  context 'with an issuer that is not trusted for the document type' do
    let(:trusted_issuers) { digital_id_trusted_issuers('org.iso.18013.5.1.mDL') }

    it 'refuses it' do
      expect(result.error).to eq(:untrusted_issuer)
    end
  end

  context 'with a document signer another authority certified' do
    let(:trusted_issuers) do
      key = OpenSSL::PKey::EC.generate('prime256v1')
      other = digital_id_certificate(subject: '/C=US/CN=Spec IACA', key:, ca: true)
      { 'org.iso.23220.photoid.1' => [other.to_pem] }
    end

    it 'refuses it even though the names match' do
      expect(result.error).to eq(:untrusted_issuer)
    end
  end

  context 'with a security object signed by another key' do
    let(:mdoc) do
      { issuer: digital_id_issuer.merge(signer_key: OpenSSL::PKey::EC.generate('prime256v1')) }
    end

    it 'refuses it' do
      expect(result.error).to eq(:issuer_signature)
    end
  end

  context 'with a security object that has expired' do
    let(:mdoc) { { valid_from: 40.days.ago, valid_until: 5.days.ago } }

    it 'refuses it' do
      expect(result.error).to eq(:expired)
    end
  end

  context 'with a security object that is not valid yet' do
    let(:mdoc) { { valid_from: 1.day.from_now } }

    it 'refuses it' do
      expect(result.error).to eq(:not_yet_valid)
    end
  end

  context 'after the document signer certificate has expired' do
    let(:now) { 2.years.from_now }
    let(:mdoc) { { valid_until: 3.years.from_now } }

    it 'refuses it' do
      expect(result.error).to eq(:issuer_certificate_validity)
    end
  end

  context 'with a response made for another request' do
    let(:device_response) do
      other = DigitalId::SessionTranscript.openid4vp_dcapi(
        origin: 'https://idp.example', nonce: 'earlier nonce', jwk_thumbprint: 't' * 32,
      )
      digital_id_device_response(session_transcript: other)
    end

    it 'refuses it' do
      expect(result.error).to eq(:device_signature)
    end
  end

  context 'with a response signed by a device the document was not issued to' do
    let(:mdoc) { { signing_key: OpenSSL::PKey::EC.generate('prime256v1') } }

    it 'refuses it' do
      expect(result.error).to eq(:device_signature)
    end
  end

  context 'with device authentication by MAC' do
    let(:mdoc) { { device_mac: true } }

    it 'refuses it' do
      expect(result.error).to eq(:device_mac_unsupported)
    end
  end

  context 'with something that is not a device response' do
    let(:device_response) { CBOR.encode('version' => '1.0') }

    it 'refuses it' do
      expect(result.error).to eq(:malformed)
    end
  end

  context 'with bytes that are not CBOR' do
    let(:device_response) { "\xff\xff\xff".b }

    it 'refuses it' do
      expect(result.success?).to eq(false)
    end
  end

  # The sample response of ISO 18013-5:2021 annex D.4.1.2 and the certificate
  # authority it chains to, as public test suites reproduce them. It is a
  # driving licence issued by "utopia iaca", valid from October 2020 to October
  # 2021, and its device authentication is a MAC from a session with a reader.
  describe 'the sample response of ISO 18013-5 annex D' do
    def fixture(name)
      [File.read(Rails.root.join('spec/fixtures/digital_id', name)).strip].pack('H*')
    end

    let(:now) { Time.utc(2021, 1, 1) }
    let(:device_response) { fixture('iso_18013_5_annex_d_device_response.hex') }
    let(:iaca) { OpenSSL::X509::Certificate.new(fixture('iso_18013_5_annex_d_iaca.hex')) }
    let(:trusted_issuers) { { 'org.iso.18013.5.1.mDL' => [iaca.to_pem] } }

    it 'passes every issuer check and stops at the MAC, which needs a reader session' do
      expect(result.error).to eq(:device_mac_unsupported)
    end

    it 'is refused once its security object has expired' do
      later = described_class.new(
        device_response:, session_transcripts: [transcript], trusted_issuers:,
        now: Time.utc(2022, 1, 1)
      ).call

      expect(later.error).to eq(:issuer_certificate_validity).or eq(:expired)
    end

    it 'is refused when one byte of an element is changed' do
      changed = device_response.sub('Doe'.b, 'Dof'.b)

      expect(changed).not_to eq(device_response)
      expect(
        described_class.new(
          device_response: changed, session_transcripts: [transcript], trusted_issuers:, now:,
        ).call.error,
      ).to eq(:element_digest)
    end

    it 'is refused without its certificate authority' do
      expect(
        described_class.new(
          device_response:, session_transcripts: [transcript],
          trusted_issuers: digital_id_trusted_issuers('org.iso.18013.5.1.mDL'), now:
        ).call.error,
      ).to eq(:untrusted_issuer)
    end
  end
end
