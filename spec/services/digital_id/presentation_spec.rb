require 'rails_helper'

RSpec.describe DigitalId::Presentation do
  include DigitalIdHelper

  subject(:result) do
    described_class.new(request:, origins:, trusted_issuers:).verify(format:, response:)
  end

  let(:request) { DigitalId::Request.generate }
  let(:origin) { 'https://idp.example' }
  let(:origins) { [origin] }
  let(:trusted_issuers) { digital_id_trusted_issuers }
  let(:mdoc) { {} }

  describe 'an OpenID4VP response through the Digital Credentials API' do
    let(:format) { 'openid4vp_dc_api' }
    let(:response) { digital_id_openid4vp_response(request:, origin:, **mdoc) }

    it 'is decrypted and verified' do
      expect(result.error).to be_nil
      expect(result.elements['org.iso.23220.1/given_name_unicode']).to eq('Anna Maria')
    end

    it 'is accepted as the JSON string an app passes on' do
      as_string = described_class.new(request:, origins:, trusted_issuers:)
        .verify(format:, response: JSON.generate(response))

      expect(as_string.success?).to eq(true)
    end

    context 'from an Android app, whose origin has two spellings' do
      let(:origin) { 'android:apk-key-hash:q83vEjRWeJCrze8SNFZ4kKvN7xI0VniQq83vEjRWeJA' }
      let(:origins) { ['android:apk-key-hash:other', origin] }

      it 'is accepted when one of the expected origins is the one signed' do
        expect(result.success?).to eq(true)
      end
    end

    context 'when it was made for a page on another origin' do
      let(:response) do
        digital_id_openid4vp_response(request:, origin: 'https://phishing.example')
      end

      it 'is refused' do
        expect(result.error).to eq(:device_signature)
      end
    end

    context 'when it answers an earlier request' do
      let(:response) do
        earlier = DigitalId::Request.new(
          nonce: 'earlier', encryption_key: request.encryption_key,
        )
        digital_id_openid4vp_response(request: earlier, origin:)
      end

      it 'is refused' do
        expect(result.error).to eq(:device_signature)
      end
    end

    context 'when it was encrypted to another key' do
      let(:response) do
        digital_id_openid4vp_response(request: DigitalId::Request.generate, origin:)
      end

      it 'is refused' do
        expect(result.error).to eq(:decryption)
      end
    end

    context 'when the wallet answered with an error' do
      let(:response) { { 'protocol' => 'openid4vp-v1-signed', 'data' => { 'error' => 'x' } } }

      it 'is refused' do
        expect(result.success?).to eq(false)
      end
    end

    context 'with an issuer that is not trusted' do
      let(:trusted_issuers) { {} }

      it 'is refused' do
        expect(result.error).to eq(:untrusted_issuer)
      end
    end
  end

  describe 'an org-iso-mdoc response through the Digital Credentials API' do
    let(:format) { 'org_iso_mdoc' }
    let(:response) { digital_id_iso_mdoc_response(request:, origin:, **mdoc) }

    it 'is decrypted and verified' do
      expect(result.error).to be_nil
      expect(result.doc_type).to eq('org.iso.23220.photoid.1')
    end

    context 'when it was made for a page on another origin' do
      let(:response) do
        digital_id_iso_mdoc_response(request:, origin: 'https://phishing.example')
      end

      it 'cannot be decrypted' do
        expect(result.error).to eq(:decryption)
      end
    end

    context 'when it answers a request with another nonce' do
      let(:response) do
        earlier = DigitalId::Request.new(nonce: 'earlier', encryption_key: request.encryption_key)
        digital_id_iso_mdoc_response(request: earlier, origin:)
      end

      it 'cannot be decrypted' do
        expect(result.error).to eq(:decryption)
      end
    end

    context 'with an element changed after the issuer signed' do
      let(:response) do
        transcript = DigitalId::SessionTranscript.iso_dcapi(
          encryption_info: request.iso_encryption_info, origin:,
        )
        device_response = digital_id_device_response(session_transcript: transcript) do |spaces, _|
          item = CBOR.decode(spaces['org.iso.23220.1'][0].value).merge('elementValue' => 'X')
          spaces['org.iso.23220.1'][0] = CBOR::Tagged.new(24, CBOR.encode(item))
        end
        enc, cipher_text = DigitalId::Hpke.seal(
          recipient_public_key: request.encryption_key, info: CBOR.encode(transcript),
          plaintext: device_response
        )
        encrypted = CBOR.encode(['dcapi', { 'enc' => enc, 'cipherText' => cipher_text }])
        { 'data' => { 'response' => DigitalId::Jose.encode64(encrypted) } }
      end

      it 'is refused' do
        expect(result.error).to eq(:element_digest)
      end
    end
  end

  describe 'an Apple identity document from an app' do
    let(:format) { 'apple_identity_document' }
    let(:apple_key) { OpenSSL::PKey::EC.generate('prime256v1') }
    let(:merchant_id) { 'merchant.gov.example' }
    let(:team_id) { 'TEAM123456' }
    let(:sent) { { nonce: request.nonce, recipient_key: apple_key, merchant_id:, team_id: } }
    let(:response) { digital_id_apple_response(**sent, **mdoc) }

    before do
      allow(IdentityConfig.store).to receive_messages(
        digital_id_apple_private_key: apple_key.to_pem,
        digital_id_apple_merchant_id: 'merchant.gov.example',
        digital_id_apple_team_id: 'TEAM123456',
      )
    end

    it 'is decrypted and verified' do
      expect(result.error).to be_nil
      expect(result.elements['org.iso.23220.1/family_name_unicode']).to eq('Eriksson')
    end

    context 'when the info parameter is the transcript wrapped as embedded CBOR' do
      let(:sent) { super().merge(wrapped_info: true) }

      it 'is still found from the hash in the envelope' do
        expect(result.success?).to eq(true)
      end
    end

    context 'when it was made with another nonce' do
      let(:sent) { super().merge(nonce: 'earlier') }

      it 'is refused' do
        expect(result.error).to eq(:session_transcript)
      end
    end

    context 'when it was made for another merchant identifier' do
      let(:sent) { super().merge(merchant_id: 'merchant.other') }

      it 'is refused' do
        expect(result.error).to eq(:session_transcript)
      end
    end

    context 'when it was encrypted to another key' do
      let(:sent) { super().merge(recipient_key: OpenSSL::PKey::EC.generate('prime256v1')) }

      it 'is refused' do
        expect(result.error).to eq(:recipient_key)
      end
    end

    context 'when no key is configured' do
      before do
        allow(IdentityConfig.store).to receive(:digital_id_apple_private_key).and_return('')
      end

      it 'is refused' do
        expect(result.error).to eq(:not_configured)
      end
    end
  end

  describe 'a format that is not known' do
    let(:format) { 'samsung_wallet_rp' }
    let(:response) { 'anything' }

    it 'is refused' do
      expect(result.error).to eq(:format)
    end
  end
end
