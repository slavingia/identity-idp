require 'rails_helper'

RSpec.describe Idv::DocumentCaptureConcern, type: :controller do
  controller(ApplicationController) do
    include Idv::DocumentCaptureConcern

    attr_accessor :document_capture_session, :facial_match

    def resolved_authn_context_result
      Struct.new(:facial_match?).new(facial_match)
    end
  end

  let(:document_capture_session) do
    DocumentCaptureSession.create!(user: create(:user), requested_at: Time.zone.now)
  end

  before do
    document_capture_session.request_passport_book!
    document_capture_session.store_result_from_response(
      DocAuth::Response.new(
        success: true,
        extra: { vendor: Idv::PassportChipReadsController::VENDOR },
        pii_from_doc: Pii::Passport.new(**Idp::Constants::MOCK_IDV_APPLICANT_WITH_PASSPORT),
      ),
      attempt: 1,
      mrz_response: DocAuth::Response.new(success: true),
    )
    controller.document_capture_session = document_capture_session
  end

  context 'when the service asks for verification without facial match' do
    before { controller.facial_match = false }

    it 'takes a chip read as the document, with the issuing source check' do
      expect(controller.selfie_requirement_met?).to eq(true)
      expect(controller.mrz_requirement_met?).to eq(true)
    end
  end

  context 'when the service asks for facial match' do
    before { controller.facial_match = true }

    it 'is not satisfied by a chip read alone' do
      expect(controller.selfie_requirement_met?).to eq(false)
    end
  end
end
