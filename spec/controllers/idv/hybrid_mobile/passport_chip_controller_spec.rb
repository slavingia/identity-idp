require 'rails_helper'

RSpec.describe Idv::HybridMobile::PassportChipController do
  include PassportChipOfferHelper

  render_views

  let(:user) { create(:user) }
  let!(:document_capture_session) do
    DocumentCaptureSession.create!(
      user:,
      requested_at: Time.zone.now,
      document_type_requested: Idp::Constants::DocumentTypes::STATE_ID_CARD,
    )
  end
  let(:top_suggestion) { 0 }
  let(:recovery) { 100 }
  let(:user_agent) { PassportChipOfferHelper::IPHONE_USER_AGENT }

  before do
    stub_passport_chip_offer(top_suggestion:, recovery:)
    session[:doc_capture_user_id] = user.id
    session[:document_capture_session_uuid] = document_capture_session.uuid
    request.headers['User-Agent'] = user_agent
    stub_analytics
  end

  after { reload_ab_tests_with_real_config }

  describe '#show' do
    it 'hands the capture session the computer is waiting on to the app' do
      get :show, params: { placement: 'document_capture_troubleshooting' }

      expect(response).to have_http_status(:ok)
      expect(response.body).to include(
        "/verify/passport_chip?document-capture-session=#{document_capture_session.uuid}",
      )
      expect(document_capture_session.reload.document_type_requested)
        .to eq(Idp::Constants::DocumentTypes::STATE_ID_CARD)
      expect(@analytics).to have_logged_event(
        :idv_passport_chip_visited,
        app_link: false,
        placement: 'document_capture_troubleshooting',
        platform: 'iphone',
        flow_path: 'hybrid',
      )
    end

    context 'on an Android phone' do
      let(:user_agent) { PassportChipOfferHelper::ANDROID_USER_AGENT }

      it 'goes back to the choice of ID and changes nothing' do
        get :show

        expect(response).to redirect_to(idv_hybrid_mobile_choose_id_type_url)
        expect(document_capture_session.reload.document_type_requested)
          .to eq(Idp::Constants::DocumentTypes::STATE_ID_CARD)
      end
    end

    context 'when the rollout is at zero' do
      let(:recovery) { 0 }

      it 'goes back to the choice of ID' do
        get :show

        expect(response).to redirect_to(idv_hybrid_mobile_choose_id_type_url)
      end
    end

    context 'without a capture session' do
      it 'is refused the way the other hybrid pages refuse it' do
        session[:doc_capture_user_id] = nil

        get :show

        expect(response).to redirect_to(root_url)
      end
    end
  end

  describe '#update' do
    before { get :show, params: { placement: 'document_capture_troubleshooting' } }

    it 'stays on the page and says so when no read has been accepted' do
      put :update

      expect(response).to redirect_to(idv_hybrid_mobile_passport_chip_url)
      expect(flash[:error]).to eq(t('doc_auth.passport_chip.not_read_yet'))

      get :show
      expect(response).to have_http_status(:ok)
      expect(response.body).to include(t('doc_auth.passport_chip.waiting_hybrid'))
    end

    it 'goes on to the page that sends the person back to their computer after a read' do
      document_capture_session.store_result_from_response(
        DocAuth::Response.new(success: true), attempt: 1
      )

      put :update

      expect(response).to redirect_to(idv_hybrid_mobile_capture_complete_url)
    end
  end

  describe '#destroy' do
    it 'returns to photographing the ID that was chosen, with the same capture session' do
      get :show, params: { placement: 'document_capture_troubleshooting' }
      delete :destroy

      expect(response).to redirect_to(idv_hybrid_mobile_document_capture_url)
      expect(document_capture_session.reload.document_type_requested)
        .to eq(Idp::Constants::DocumentTypes::STATE_ID_CARD)
      expect(document_capture_session.cancelled_at).to be_nil
      expect(session[:document_capture_session_uuid]).to eq(document_capture_session.uuid)
      expect(@analytics).to have_logged_event(
        :idv_passport_chip_left,
        placement: 'document_capture_troubleshooting', flow_path: 'hybrid', via: 'button',
      )
    end

    context 'when the person came from the suggestion above the choices' do
      let(:top_suggestion) { 100 }
      let(:recovery) { 0 }

      it 'returns to the choice of ID with nothing chosen' do
        get :show, params: { placement: 'top_suggestion' }
        delete :destroy

        expect(response).to redirect_to(idv_hybrid_mobile_choose_id_type_url)
        expect(document_capture_session.reload.document_type_requested).to be_nil
      end
    end
  end
end
