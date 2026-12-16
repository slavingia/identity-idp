# frozen_string_literal: true

module Idv
  # Sends a person who is verifying their identity in the browser to the native
  # app to read their passport's chip, and waits for the result the same way
  # the page that waits for photos taken on a phone does.
  class PassportChipController < ApplicationController
    include RenderConditionConcern
    include Idv::AvailabilityConcern
    include IdvStepConcern
    include Idv::ReplaceCaptureSessionConcern

    check_or_render_not_found -> { FeatureManagement.passport_chip_in_app_enabled? }
    before_action :confirm_document_capture_session

    def show
      if document_capture_session.cancelled_at
        replace_document_capture_session(document_capture_session)
      end
      document_capture_session.request_passport_book!
      document_capture_session.update!(requested_at: Time.zone.now)
      idv_session.flow_path = 'hybrid'
      analytics.idv_passport_chip_visited(app_link: false)

      @app_link = idv_passport_chip_url('document-capture-session': document_capture_session.uuid)
      @qr_code = RQRCode::QRCode.new(@app_link).as_png(size: 240).to_data_url
    end

    # Leaves the hand-off for the choice of ID. Showing this page put the
    # session on the path that waits for a phone, and the choice is only shown
    # off that path, so this puts it back. The link that was shown is
    # withdrawn for good: its capture session stays cancelled and a new one
    # takes its place.
    def destroy
      PassportChip::StoredPortrait.discard(document_capture_session.uuid)
      PassportChip::PendingPasskey.discard(document_capture_session.uuid)
      replace_document_capture_session(document_capture_session)
      idv_session.flow_path = 'standard'
      analytics.idv_passport_chip_left

      redirect_to idv_choose_id_type_url
    end

    private

    def document_capture_session
      return @document_capture_session if defined?(@document_capture_session)
      @document_capture_session = DocumentCaptureSession.find_by(
        uuid: idv_session.document_capture_session_uuid,
      )
    end

    def confirm_document_capture_session
      redirect_to idv_choose_id_type_url if document_capture_session.nil?
    end
  end
end
