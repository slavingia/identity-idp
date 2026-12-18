# frozen_string_literal: true

module Idv
  # The wallet ID page puts the session on the path that waits for a result
  # from elsewhere, as the passport chip page does. Leaving it, by its button
  # or by going back in the browser, withdraws the link and puts the session
  # back on the standard path.
  module DigitalIdLeaveConcern
    extend ActiveSupport::Concern

    HAND_OFF_SESSION_KEY = :digital_id_hand_off
    REQUEST_SESSION_KEY = :digital_id_request

    included do
      include Idv::ReplaceCaptureSessionConcern
    end

    def begin_digital_id_hand_off
      session[HAND_OFF_SESSION_KEY] = idv_session.document_capture_session_uuid
    end

    def digital_id_hand_off_pending?
      session[HAND_OFF_SESSION_KEY].present? && idv_session.flow_path == 'hybrid' &&
        session[HAND_OFF_SESSION_KEY] == idv_session.document_capture_session_uuid
    end

    # @param [String] via How the person left: by the page's button, or by navigation
    def leave_digital_id_hand_off(via:)
      session.delete(HAND_OFF_SESSION_KEY)
      session.delete(REQUEST_SESSION_KEY)
      replace_document_capture_session(document_capture_session)
      idv_session.flow_path = 'standard'
      analytics.idv_digital_id_left(via:)
    end

    def leave_pending_digital_id_hand_off
      return if !digital_id_hand_off_pending?
      leave_digital_id_hand_off(via: 'navigation')
    end

    def finish_digital_id_hand_off
      session.delete(HAND_OFF_SESSION_KEY)
    end
  end
end
