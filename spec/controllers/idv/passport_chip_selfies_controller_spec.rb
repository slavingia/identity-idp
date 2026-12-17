require 'rails_helper'

RSpec.describe Idv::PassportChipSelfiesController do
  include PassportChipHelper

  let(:user) { create(:user) }
  let(:document_capture_session) do
    DocumentCaptureSession.create!(user:, requested_at: Time.zone.now)
  end
  let(:uuid) { document_capture_session.uuid }
  let(:attested) { true }
  let(:liveness_required) { true }
  let(:portrait) { PassportChip::Portrait.new(image: "\xFF\xD8\xFFchip".b, format: 'jpeg') }
  let(:comparison) { FaceMatch::Result.new(match: true, live: true, score: 0.98, vendor: 'spec') }
  let(:adapter) do
    instance_double(
      FaceMatch::Adapters::Refusing, capture_kind: nil, begin_capture: nil, compare: comparison,
    )
  end

  before do
    stub_analytics
    allow(IdentityConfig.store).to receive_messages(
      passport_chip_in_app_enabled: true,
      native_app_attestation_enabled: true,
      passport_chip_portrait_requested: true,
      face_match_liveness_required: liveness_required,
    )
    allow(controller).to receive(:app_attested?).and_return(attested)
    claim_passport_chip_capture_session(uuid)
    allow(FaceMatch).to receive(:adapter).and_return(adapter)
    document_capture_session.request_passport_book!
    document_capture_session.store_result_from_response(
      DocAuth::Response.new(
        success: true,
        pii_from_doc: Pii::Passport.new(**Idp::Constants::MOCK_IDV_APPLICANT_WITH_PASSPORT),
      ),
      attempt: 1,
      mrz_response: DocAuth::Response.new(success: true),
    )
    PassportChip::StoredPortrait.keep(uuid, portrait)
  end

  describe '#show' do
    it 'issues a nonce that is also the attestation challenge' do
      get :show, params: { 'document-capture-session' => uuid }

      body = JSON.parse(response.body)
      expect(body.keys).to contain_exactly('nonce', 'expires_in')
      expect(session[AppAttestationConcern::CHALLENGE_SESSION_KEY]['value']).to eq(body['nonce'])
    end

    context 'when the comparison service runs its own live capture' do
      let(:offered) do
        {
          'kind' => 'aws_face_liveness',
          'session_id' => 'session-1',
          'region' => 'us-east-1',
          'expires_in' => 180,
          'credentials' => { 'access_key_id' => 'stub' },
        }
      end

      before do
        allow(adapter).to receive(:capture_kind).and_return('aws_face_liveness')
        allow(adapter).to receive(:begin_capture).with(reference: portrait.image)
          .and_return(offered)
      end

      it 'passes the session on, keeps it, and shortens the nonce to the session' do
        get :show, params: { 'document-capture-session' => uuid }

        body = JSON.parse(response.body)
        expect(body['capture']).to eq(offered.except('expires_in'))
        expect(body['expires_in']).to eq(180)
        expect(PassportChip::LivenessSession.take(uuid)).to eq('session-1')
      end

      it 'says the check is unavailable when no session could be made' do
        allow(adapter).to receive(:begin_capture).and_return(nil)

        get :show, params: { 'document-capture-session' => uuid }

        expect(response).to have_http_status(:unprocessable_content)
        expect(JSON.parse(response.body)['error']).to eq('selfie_unavailable')
      end

      context 'when the app posts after the capture' do
        let(:attested) { true }
        let(:selfie) { { liveness: { provider: 'aws_face_liveness', session_id: 'other' } } }

        def submit
          get :show, params: { 'document-capture-session' => uuid }
          nonce = JSON.parse(response.body)['nonce']
          post :create, params: { document_capture_session_uuid: uuid, nonce:, selfie: },
                        as: :json
        end

        it 'judges the session the server made, whatever the app names, and only once' do
          submit

          expect(adapter).to have_received(:compare)
            .with(reference: portrait.image, probe: '', capture: 'session-1')
          expect(JSON.parse(response.body)).to eq('verified' => true)
          expect(PassportChip::LivenessSession.take(uuid)).to be_nil
        end

        context 'with a picture, or without naming the capture' do
          [
            { image: 'cGljdHVyZQ==', liveness: { provider: 'aws_face_liveness' } },
            { liveness: { provider: 'head-turn-v1' } },
            {},
          ].each do |sent|
            it "refuses #{sent.keys.inspect}" do
              allow(adapter).to receive(:compare)
              get :show, params: { 'document-capture-session' => uuid }
              nonce = JSON.parse(response.body)['nonce']

              post :create,
                   params: { document_capture_session_uuid: uuid, nonce:, selfie: sent },
                   as: :json

              expect(JSON.parse(response.body)['error']).to eq('selfie_malformed')
              expect(adapter).not_to have_received(:compare)
            end
          end
        end
      end
    end

    it 'is refused when no chip photo is held for the session' do
      PassportChip::StoredPortrait.discard(uuid)

      get :show, params: { 'document-capture-session' => uuid }

      expect(JSON.parse(response.body)).to eq('verified' => false, 'error' => 'chip_read_missing')
    end

    it 'is not found unless the server asks for the chip photo' do
      allow(IdentityConfig.store).to receive(:passport_chip_portrait_requested).and_return(false)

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
    let(:nonce) { 'issued-nonce' }
    let(:selfie) { "\xFF\xD8\xFFselfie".b }
    let(:params) do
      {
        document_capture_session_uuid: uuid,
        nonce:,
        selfie: { image: Base64.strict_encode64(selfie) },
      }
    end

    subject(:response) do
      session[described_class::NONCE_SESSION_KEY] = { 'value' => 'issued-nonce', 'uuid' => uuid }
      post :create, params:, as: :json
    end

    it 'compares the selfie with the chip photo and records a passed selfie' do
      expect(JSON.parse(response.body)).to eq('verified' => true)
      expect(adapter).to have_received(:compare)
        .with(reference: portrait.image, probe: selfie, capture: nil)

      result = document_capture_session.reload.load_result
      expect(result.selfie_check_passed?).to eq(true)
      expect(PassportChip::StoredPortrait.image_for(uuid)).to be_nil
      expect(@analytics).to have_logged_event(
        :idv_passport_chip_selfie_submitted,
        hash_including(success: true, match: true, live: true, vendor: 'spec'),
      )
    end

    context 'when the app reports how it prompted a live capture' do
      let(:comparison) { FaceMatch::Result.new(match: true, live: nil, vendor: 'spec') }
      let(:params) do
        super().deep_merge(
          selfie: {
            liveness: {
              provider: 'head-turn-v1',
              transcript: {
                provider: 'head-turn-v1',
                started: '2026-12-15T12:00:00Z',
                steps: [{ ask: 'left', shown_ms: 0, met_ms: 900, yaw: -22 }],
                verdict: 'live',
              },
            },
          },
        )
      end

      it 'records it with the outcome and does not let it stand in for a liveness judgment' do
        expect(JSON.parse(response.body)).to eq(
          'verified' => false, 'error' => 'selfie_liveness_unavailable',
        )
        expect(@analytics).to have_logged_event(
          :idv_passport_chip_selfie_submitted,
          hash_including(
            success: false,
            liveness_provider: 'head-turn-v1',
            liveness_transcript: {
              'provider' => 'head-turn-v1',
              'started' => '2026-12-15T12:00:00Z',
              'steps' => [{ 'ask' => 'left', 'shown_ms' => 0, 'met_ms' => 900, 'yaw' => -22 }],
            },
          ),
        )
      end
    end

    context 'when the picture is too poor to compare' do
      let(:comparison) { FaceMatch::Result.new(match: false, usable: false) }

      it 'says so and records no selfie either way' do
        expect(JSON.parse(response.body)).to eq('verified' => false, 'error' => 'selfie_quality')
        expect(document_capture_session.reload.load_result.selfie_status)
          .to eq(:not_processed)
      end
    end

    context 'when the faces do not match' do
      let(:comparison) { FaceMatch::Result.new(match: false, live: true) }

      it 'records a failed selfie and keeps the photo for another try' do
        expect(JSON.parse(response.body)).to eq('verified' => false, 'error' => 'selfie_no_match')
        expect(document_capture_session.reload.load_result.selfie_status).to eq(:fail)
        expect(PassportChip::StoredPortrait.image_for(uuid)).to eq(portrait.image)
      end
    end

    context 'when the service matches faces but does not judge liveness' do
      let(:comparison) { FaceMatch::Result.new(match: true, live: nil) }

      it 'does not pass while liveness is required' do
        expect(JSON.parse(response.body)).to eq(
          'verified' => false, 'error' => 'selfie_liveness_unavailable',
        )
        expect(document_capture_session.reload.load_result.selfie_check_passed?).to eq(false)
      end

      context 'and liveness is not required' do
        let(:liveness_required) { false }

        it 'passes' do
          expect(JSON.parse(response.body)).to eq('verified' => true)
        end
      end
    end

    context 'when the service cannot answer' do
      let(:comparison) { FaceMatch::Result.new(match: false, error: :timeout) }

      it 'is refused without recording a selfie either way' do
        expect(JSON.parse(response.body)).to eq(
          'verified' => false, 'error' => 'selfie_unavailable',
        )
        expect(document_capture_session.reload.load_result.selfie_status)
          .to eq(:not_processed)
      end
    end

    context 'without a verified app attestation' do
      let(:attested) { false }

      it 'is refused before anything is compared' do
        expect(JSON.parse(response.body)).to eq('verified' => false, 'error' => 'attestation')
        expect(adapter).not_to have_received(:compare)
      end
    end

    context 'with a nonce that was not issued' do
      let(:nonce) { 'another' }

      it 'is refused' do
        expect(JSON.parse(response.body)).to eq('verified' => false, 'error' => 'nonce')
      end
    end
  end
end
