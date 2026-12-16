# frozen_string_literal: true

module Idv
  # A capture session whose link was handed to the native app is not used
  # again once it has been cancelled. It stays cancelled, so the link stays
  # refused, and the browser carries on with a new one.
  module ReplaceCaptureSessionConcern
    def replace_document_capture_session(cancelled)
      cancelled.update!(cancelled_at: Time.zone.now) if cancelled.cancelled_at.nil?
      replacement = DocumentCaptureSession.create!(
        user_id: cancelled.user_id,
        issuer: cancelled.issuer,
        mdl_enabled: cancelled.mdl_enabled,
      )
      idv_session.document_capture_session_uuid = replacement.uuid
      @document_capture_session = replacement
    end
  end
end
