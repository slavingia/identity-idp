require 'rails_helper'

RSpec.describe Idv::PassportChipController do
  include FlowPolicyHelper
  include PassportChipOfferHelper

  let(:user) { create(:user) }
  let(:document_capture_session) do
    create(
      :document_capture_session,
      user:,
      document_type_requested: Idp::Constants::DocumentTypes::STATE_ID_CARD,
    )
  end
  let(:top_suggestion) { 100 }
  let(:recovery) { 0 }
  let(:platforms) { ['iphone'] }
  let(:user_agent) { PassportChipOfferHelper::IPHONE_USER_AGENT }

  before do
    stub_passport_chip_offer(top_suggestion:, recovery:, platforms:)
    stub_sign_in(user)
    subject.idv_session.document_capture_session_uuid = document_capture_session.uuid
    stub_up_to(:hybrid_handoff, idv_session: subject.idv_session)
    request.headers['User-Agent'] = user_agent
    stub_analytics
  end

  after { reload_ab_tests_with_real_config }

  describe '#show' do
    it 'is shown to a person on an iPhone and records the placement they came from' do
      get :show, params: { placement: 'top_suggestion' }

      expect(response).to have_http_status(:ok)
      expect(@analytics).to have_logged_event(
        :idv_passport_chip_visited,
        app_link: false, placement: 'top_suggestion', platform: 'iphone', flow_path: 'standard',
      )
    end

    context 'with the page drawn' do
      render_views

      it 'names only the store an iPhone has' do
        allow(IdentityConfig.store).to receive_messages(
          passport_chip_app_store_url: 'https://apps.example.com/app',
          passport_chip_play_store_url: 'https://play.example.com/app',
        )
        get :show, params: { placement: 'top_suggestion' }

        expect(response.body).to include('https://apps.example.com/app')
        expect(response.body).not_to include('https://play.example.com/app')
      end
    end

    it 'is not shown for a placement it does not know, or for none' do
      get :show, params: { placement: 'elsewhere' }
      expect(response).to redirect_to(idv_choose_id_type_url)

      get :show
      expect(response).to redirect_to(idv_choose_id_type_url)
      expect(@analytics).not_to have_logged_event(:idv_passport_chip_visited)
    end

    {
      'an Android phone' => PassportChipOfferHelper::ANDROID_USER_AGENT,
      'a computer' => PassportChipOfferHelper::DESKTOP_USER_AGENT,
      'an iPad' => PassportChipOfferHelper::IPAD_USER_AGENT,
    }.each do |device, agent|
      context "on #{device}" do
        let(:user_agent) { agent }

        it 'goes back to the choice of ID and changes nothing' do
          get :show

          expect(response).to redirect_to(idv_choose_id_type_url)
          expect(document_capture_session.reload.document_type_requested)
            .to eq(Idp::Constants::DocumentTypes::STATE_ID_CARD)
          expect(subject.idv_session.flow_path).to eq('standard')
        end
      end
    end

    context 'on a computer, when desktop is among the platforms' do
      let(:user_agent) { PassportChipOfferHelper::DESKTOP_USER_AGENT }
      let(:platforms) { %w[iphone desktop] }

      render_views

      it 'names both stores, since the phone could be either' do
        allow(IdentityConfig.store).to receive_messages(
          passport_chip_app_store_url: 'https://apps.example.com/app',
          passport_chip_play_store_url: 'https://play.example.com/app',
        )
        get :show, params: { placement: 'choose_id_link' }

        expect(response.body).to include('https://apps.example.com/app')
        expect(response.body).to include('https://play.example.com/app')
      end

      it 'is shown from the link under the choices' do
        get :show, params: { placement: 'choose_id_link' }

        expect(response).to have_http_status(:ok)
      end
    end

    context 'when the rollout is at zero' do
      let(:top_suggestion) { 0 }

      it 'goes back to the choice of ID' do
        get :show

        expect(response).to redirect_to(idv_choose_id_type_url)
      end
    end
  end

  describe '#destroy' do
    it 'returns to the choice of ID for a person who came from it' do
      get :show, params: { placement: 'top_suggestion' }
      delete :destroy

      expect(response).to redirect_to(idv_choose_id_type_url)
      expect(@analytics).to have_logged_event(
        :idv_passport_chip_left, placement: 'top_suggestion', flow_path: 'standard', via: 'button'
      )
    end

    context 'when the person came from where photographing an ID had gone wrong' do
      let(:top_suggestion) { 0 }
      let(:recovery) { 100 }

      it 'returns there, with the ID they had chosen, on a new capture session' do
        get :show, params: { placement: 'document_capture_troubleshooting' }
        delete :destroy

        expect(response).to redirect_to(idv_document_capture_url)
        replacement = DocumentCaptureSession.find_by(
          uuid: subject.idv_session.document_capture_session_uuid,
        )
        expect(replacement.uuid).not_to eq(document_capture_session.uuid)
        expect(replacement.document_type_requested)
          .to eq(Idp::Constants::DocumentTypes::STATE_ID_CARD)
        expect(document_capture_session.reload.cancelled_at).to be_present
        expect(subject.idv_session.flow_path).to eq('standard')
      end
    end
  end
end
