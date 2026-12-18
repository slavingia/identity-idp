require 'rails_helper'

RSpec.describe Idv::DigitalIdPresentationsController do
  include DigitalIdHelper

  let(:enabled) { true }
  let(:attested) { true }
  let(:user) { create(:user) }
  let(:document_capture_session) do
    DocumentCaptureSession.create!(user:, requested_at: Time.zone.now)
  end
  let(:uuid) { document_capture_session.uuid }
  let(:reader_key) { OpenSSL::PKey::EC.generate('prime256v1') }
  let(:reader_certificate) do
    digital_id_certificate(subject: '/C=US/CN=Spec Reader', key: reader_key)
  end
  let(:fingerprint) { (['AB:CD:EF:01:23:45:67:89'] * 4).join(':') }
  let(:origin) do
    digest = [fingerprint.delete(':')].pack('H*')
    "android:apk-key-hash:#{Base64.strict_encode64(digest).delete('=')}"
  end
  let(:satisfies_facial_match) { false }

  before do
    stub_analytics
    allow(IdentityConfig.store).to receive_messages(
      digital_id_in_app_enabled: enabled,
      native_app_attestation_enabled: true,
      digital_id_trusted_issuers: digital_id_trusted_issuers,
      digital_id_openid4vp_certificate: reader_certificate.to_pem,
      digital_id_openid4vp_private_key: reader_key.to_pem,
      digital_id_satisfies_facial_match: satisfies_facial_match,
      native_app_android_apps: [
        { 'package_name' => 'gov.example', 'sha256_cert_fingerprints' => [fingerprint] },
      ],
    )
    allow(controller).to receive(:app_attested?).and_return(attested)
  end

  describe '#show' do
    subject(:response) { get :show, params: { 'document-capture-session' => uuid } }

    it 'issues a nonce that is also the attestation challenge, and a signed request' do
      body = JSON.parse(response.body)
      offered = JSON.parse(body['digital_id']['openid4vp_dc_api']['request'])
      payload = JSON.parse(
        DigitalId::Jose.decode64(offered['requests'][0]['data']['request'].split('.')[1]),
      )

      expect(body['nonce']).to be_present
      expect(session[AppAttestationConcern::CHALLENGE_SESSION_KEY]['value']).to eq(body['nonce'])
      expect(offered['requests'][0]['protocol']).to eq('openid4vp-v1-signed')
      expect(payload['nonce']).to eq(body['nonce'])
      expect(payload['expected_origins']).to include(origin)
      expect(body['digital_id']).not_to have_key('apple_identity_document')
    end

    it 'hints at the account when configured to' do
      allow(IdentityConfig.store).to receive(:passport_chip_account_hint_enabled).and_return(true)

      expect(JSON.parse(response.body)['account']).to eq(
        EmailMasker.mask(user.last_sign_in_email_address.email),
      )
    end

    it 'does not hint at the account by default' do
      expect(JSON.parse(response.body)).not_to have_key('account')
    end

    context 'when no issuer is trusted' do
      before do
        allow(IdentityConfig.store).to receive(:digital_id_trusted_issuers).and_return({})
      end

      it 'offers nothing' do
        expect(JSON.parse(response.body)['digital_id']).to eq({})
      end
    end

    context 'when disabled' do
      let(:enabled) { false }

      it 'is not found' do
        expect(response).to have_http_status(:not_found)
      end
    end

    context 'for a capture session that does not exist' do
      let(:uuid) { 'unknown' }

      it 'is not found' do
        expect(response).to have_http_status(:not_found)
      end
    end
  end

  describe '#create' do
    let(:wallet_request) { DigitalId::Request.generate }
    let(:presented_origin) { origin }
    let(:sent_nonce) { wallet_request.nonce }
    let(:wallet_response) do
      digital_id_openid4vp_response(request: wallet_request, origin: presented_origin)
    end
    let(:params) do
      {
        document_capture_session_uuid: uuid,
        nonce: sent_nonce,
        digital_id: { format: 'openid4vp_dc_api', response: JSON.generate(wallet_response) },
      }
    end

    subject(:response) do
      session[described_class::REQUEST_SESSION_KEY] = wallet_request.to_session.merge(
        'uuid' => uuid, 'issued_at' => Time.zone.now.to_i,
      )
      post :create, params:, as: :json
    end

    it 'stores a wallet ID result on the capture session, with no selfie claimed' do
      expect(JSON.parse(response.body)).to eq('verified' => true)

      result = document_capture_session.reload.load_result
      expect(document_capture_session.wallet_id_requested?).to eq(true)
      expect(result.success?).to eq(true)
      expect(result.selfie_check_passed?).to eq(false)
      expect(result.mrz_status).to eq(:not_processed)
      expect(result.digital_id.to_h.symbolize_keys).to include(
        format: 'openid4vp_dc_api', doc_type: 'org.iso.23220.photoid.1',
      )
      expect(result.pii_from_doc.to_h).to include(
        first_name: 'Anna Maria', last_name: 'Eriksson', dob: '1974-08-12',
        document_type_received: 'passport'
      )
      expect(@analytics).to have_logged_event(
        :idv_digital_id_submitted,
        hash_including(
          success: true, source: 'app', attested: true, satisfies_facial_match: false,
        ),
      )
    end

    it 'uses the request once' do
      response

      expect(session[described_class::REQUEST_SESSION_KEY]).to be_nil
    end

    context 'when it was presented to another app' do
      let(:presented_origin) { 'android:apk-key-hash:someoneelse' }

      it 'is refused and a failed result is stored' do
        expect(response).to have_http_status(:unprocessable_entity)
        expect(JSON.parse(response.body)).to eq(
          'verified' => false, 'error' => 'digital_id_device_signature',
        )
        expect(document_capture_session.reload.load_result.success?).to eq(false)
      end
    end

    context 'with a nonce other than the one issued' do
      let(:sent_nonce) { 'another' }

      it 'is refused' do
        expect(JSON.parse(response.body)).to eq('verified' => false, 'error' => 'nonce')
      end
    end

    context 'without a verified app attestation' do
      let(:attested) { false }

      it 'is refused before anything is read' do
        expect(JSON.parse(response.body)).to eq('verified' => false, 'error' => 'attestation')
        expect(document_capture_session.reload.load_result).to be_nil
      end
    end

    context 'with a format that is not known' do
      let(:params) { super().merge(digital_id: { format: 'samsung_wallet_rp', response: 'x' }) }

      it 'is refused' do
        expect(JSON.parse(response.body)).to eq(
          'verified' => false, 'error' => 'digital_id_format',
        )
      end
    end
  end
end
