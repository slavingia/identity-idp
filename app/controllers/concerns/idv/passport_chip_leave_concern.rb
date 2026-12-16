# frozen_string_literal: true

module Idv
  # Showing the page that hands a person to the native app puts the session on
  # the path that waits for a result from elsewhere, where the choice of ID and
  # the capture step are not shown. Leaving that page, by its own button or by
  # going back in the browser, has to undo that: the link that was shown is
  # withdrawn for good, a new capture session takes its place, and the session
  # is back on the path it was on.
  module PassportChipLeaveConcern
    extend ActiveSupport::Concern

    included do
      include Idv::ReplaceCaptureSessionConcern
      include Idv::PassportChipReturnConcern
    end

    def passport_chip_hand_off_pending?
      remembered = session[PassportChipReturnConcern::RETURN_SESSION_KEY]
      remembered.present? && idv_session.flow_path == 'hybrid' &&
        remembered['uuid'] == idv_session.document_capture_session_uuid
    end

    # @param [String] via How the person left: by the page's button, or by navigation
    # @return [Boolean] Whether the person came from the capture step
    def leave_passport_chip_hand_off(via:)
      placement = passport_chip_return_placement
      discard_passport_chip_hand_off(document_capture_session)
      replace_document_capture_session(document_capture_session)
      idv_session.flow_path = 'standard'
      back_to_capture = restore_passport_chip_return(document_capture_session)
      analytics.idv_passport_chip_left(placement:, flow_path: 'standard', via:)
      back_to_capture
    end

    # The face picture and the passkey held for the capture session whose link
    # is being withdrawn go with it
    def discard_passport_chip_hand_off(capture_session)
      PassportChip::StoredPortrait.discard(capture_session.uuid)
      PassportChip::PendingPasskey.discard(capture_session.uuid)
    end

    def leave_pending_passport_chip_hand_off
      return if !passport_chip_hand_off_pending?
      leave_passport_chip_hand_off(via: 'navigation')
    end

    def finish_passport_chip_hand_off
      session.delete(PassportChipReturnConcern::RETURN_SESSION_KEY)
    end
  end
end
