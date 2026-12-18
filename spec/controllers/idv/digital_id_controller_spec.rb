require 'rails_helper'

RSpec.describe Idv::DigitalIdController do
  include DigitalIdHelper
  include FlowPolicyHelper

  let(:user) { create(:user) }
  let(:enabled) { true }
  let(:reader_key) { OpenSSL::PKey::EC.generate('prime256v1') }
  let(:reader_certificate) do
    digital_id_certificate(subject: '/C=US/CN=Spec Reader', key: reader_key)
  end
  let(:document_capture_session) do
    DocumentCaptureSession.create!(user:, requested_at: Time.zone.now)
  end

  before do
    stub_sign_in(user)
    stub_up_to(:agreement, idv_session: subject.idv_session)
    subject.idv_session.document_capture_session_uuid = document_capture_session.uuid
    stub_analytics
    allow(IdentityConfig.store).to receive_messages(
      digital_id_enabled: enabled,
      digital_id_in_app_enabled: false,
      digital_id_trusted_issuers: digital_id_trusted_issuers,
      digital_id_openid4vp_certificate: reader_certificate.to_pem,
      digital_id_openid4vp_private_key: reader_key.to_pem,
      digital_id_iso_mdoc_certificate: reader_certificate.to_pem,
      digital_id_iso_mdoc_private_key: reader_key.to_pem,
    )
  end

  describe '#show' do
    it 'asks for a wallet ID and waits the way the hybrid flow does' do
      get :show

      expect(response).to have_http_status(:ok)
      expect(document_capture_session.reload.wallet_id_requested?).to eq(true)
      expect(subject.idv_session.flow_path).to eq('hybrid')
    end

    context 'when disabled' do
      let(:enabled) { false }

      it 'is not found' do
        get :show

        expect(response).to have_http_status(:not_found)
      end
    end
  end

  describe '#new' do
    it 'writes a request for each protocol, for this origin, and keeps the key' do
      post :new

      requests = JSON.parse(response.body)['requests']
      expect(requests.map { |one| one['protocol'] }).to eq(%w[org-iso-mdoc openid4vp-v1-signed])
      expect(session[described_class::REQUEST_SESSION_KEY]).to include(
        'uuid' => document_capture_session.uuid,
      )
      expect(response.body).not_to include('PRIVATE KEY')
    end
  end

  describe '#create' do
    let(:wallet_request) { DigitalId::Request.generate }
    let(:origin) { "http://#{IdentityConfig.store.domain_name}" }
    let(:wallet_response) { digital_id_iso_mdoc_response(request: wallet_request, origin:) }

    before do
      session[described_class::REQUEST_SESSION_KEY] = wallet_request.to_session.merge(
        'uuid' => document_capture_session.uuid, 'issued_at' => Time.zone.now.to_i,
      )
    end

    it 'verifies an org-iso-mdoc answer and stores the result' do
      post :create, params: wallet_response, as: :json

      expect(JSON.parse(response.body)).to eq('verified' => true)
      expect(document_capture_session.reload.load_result.digital_id.to_h.symbolize_keys).to include(
        format: 'org_iso_mdoc',
      )
    end

    it 'verifies an OpenID4VP answer' do
      post :create,
           params: digital_id_openid4vp_response(request: wallet_request, origin:),
           as: :json

      expect(JSON.parse(response.body)).to eq('verified' => true)
    end

    context 'when the answer was given to a page on another origin' do
      let(:origin) { 'https://phishing.example' }

      it 'is refused' do
        post :create, params: wallet_response, as: :json

        expect(response).to have_http_status(:unprocessable_entity)
      end
    end

    it 'refuses the same answer a second time' do
      post :create, params: wallet_response, as: :json
      post :create, params: wallet_response, as: :json

      expect(JSON.parse(response.body)).to eq(
        'verified' => false, 'error' => 'digital_id_request',
      )
    end

    context 'when the request has expired' do
      before do
        session[described_class::REQUEST_SESSION_KEY]['issued_at'] = 10.minutes.ago.to_i
      end

      it 'is refused' do
        post :create, params: wallet_response, as: :json

        expect(JSON.parse(response.body)).to eq(
          'verified' => false, 'error' => 'digital_id_request',
        )
      end
    end
  end
end
