require 'rails_helper'
require 'webauthn/fake_client'

RSpec.describe Idv::PassportChipPasskeysController do
  include PassportChipHelper

  let(:user) { create(:user) }
  let(:document_capture_session) do
    DocumentCaptureSession.create!(user:, requested_at: Time.zone.now)
  end
  let(:uuid) { document_capture_session.uuid }
  let(:attested) { true }
  let(:origin) { "http://#{IdentityConfig.store.domain_name}" }

  before do
    stub_analytics
    allow(IdentityConfig.store).to receive_messages(
      passport_chip_in_app_enabled: true,
      native_app_attestation_enabled: true,
      passport_chip_passkey_enabled: true,
    )
    allow(controller).to receive(:app_attested?).and_return(attested)
    claim_passport_chip_capture_session(uuid)
  end

  describe '#show' do
    it 'offers creation options that name the account only by a masked address' do
      get :show, params: { 'document-capture-session' => uuid }

      options = JSON.parse(response.body)['public_key']
      expect(options['user']['name']).to eq(EmailMasker.mask(user.email_addresses.first.email))
      expect(response.body).not_to include(user.email_addresses.first.email)
      expect(options['authenticator_selection']).to eq(
        'authenticator_attachment' => 'platform',
        'resident_key' => 'required',
        'user_verification' => 'required',
      )
      expect(options['rp']['id']).to eq(IdentityConfig.store.domain_name)
    end

    it 'is not found unless enabled' do
      allow(IdentityConfig.store).to receive(:passport_chip_passkey_enabled).and_return(false)

      get :show, params: { 'document-capture-session' => uuid }

      expect(response).to have_http_status(:not_found)
    end
  end

  describe 'what the app can act on' do
    it 'says the path is switched off' do
      allow(IdentityConfig.store).to receive(:passport_chip_in_app_enabled).and_return(false)

      get :show, params: { 'document-capture-session' => uuid }

      expect(response).to have_http_status(:service_unavailable)
      expect(JSON.parse(response.body)).to eq('error' => 'unavailable')
    end

    it 'asks an older app to upgrade' do
      allow(IdentityConfig.store).to receive(:passport_chip_minimum_app_version)
        .and_return('1.4.0')
      request.headers['X-Login-App-Version'] = '1.3.0'

      get :show, params: { 'document-capture-session' => uuid }

      expect(response).to have_http_status(:upgrade_required)
      expect(JSON.parse(response.body)).to include(
        'error' => 'upgrade_required', 'minimum_version' => '1.4.0',
      )
    end

    it 'refuses a client that did not claim the capture session, and does not let it claim' do
      session.delete(:passport_chip_claims)

      get :show, params: { 'document-capture-session' => uuid }

      expect(response).to have_http_status(:conflict)
      expect(JSON.parse(response.body)).to eq('error' => 'claimed')
      expect(session[:passport_chip_claims]).to be_nil
    end

    it 'refuses a submission from a client that did not claim the capture session' do
      session.delete(:passport_chip_claims)

      post :create, params: { document_capture_session_uuid: uuid }, as: :json

      expect(response).to have_http_status(:conflict)
    end

    it 'refuses when nobody has claimed the capture session' do
      other = DocumentCaptureSession.create!(user:, requested_at: Time.zone.now)

      get :show, params: { 'document-capture-session' => other.uuid }

      expect(response).to have_http_status(:conflict)
    end
  end

  describe '#create' do
    let(:challenge) { SecureRandom.random_bytes(32) }
    let(:user_verified) { true }
    let(:made_for) { origin }
    let(:credential) do
      WebAuthn::FakeClient.new(made_for).create(
        challenge: Base64.urlsafe_encode64(challenge, padding: false), user_verified:,
      )
    end
    let(:params) do
      {
        document_capture_session_uuid: uuid,
        nonce: 'issued-nonce',
        attestation_object: credential['response']['attestationObject'],
        client_data_json: credential['response']['clientDataJSON'],
        transports: 'internal,hybrid',
        device_name: 'This phone',
      }
    end

    subject(:response) do
      session[described_class::NONCE_SESSION_KEY] = {
        'value' => 'issued-nonce',
        'uuid' => uuid,
        'challenge' => Base64.strict_encode64(challenge),
      }
      post :create, params:, as: :json
    end

    it 'holds a verified passkey for the browser to confirm, and adds nothing to the account' do
      expect(JSON.parse(response.body)).to eq(
        'verified' => true, 'pending' => 'browser_confirmation',
      )
      expect(user.reload.webauthn_configurations).to be_empty
      expect(PassportChip::PendingPasskey.for(uuid)).to have_attributes(
        name: 'This phone', transports: %w[internal hybrid],
      )
    end

    context 'when the passkey was made for another site' do
      let(:made_for) { 'https://phishing.example' }

      it 'is refused' do
        expect(JSON.parse(response.body)).to eq('verified' => false, 'error' => 'passkey')
        expect(PassportChip::PendingPasskey.for(uuid)).to be_nil
      end
    end

    context 'when the person was not verified by the device' do
      let(:user_verified) { false }

      it 'is refused' do
        expect(JSON.parse(response.body)).to eq(
          'verified' => false, 'error' => 'passkey_user_verification',
        )
      end
    end

    context 'without a verified app attestation' do
      let(:attested) { false }

      it 'is refused' do
        expect(JSON.parse(response.body)).to eq('verified' => false, 'error' => 'attestation')
      end
    end
  end
end
